// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

#include "formats/bmff/assessor.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>

#include "absl/base/attributes.h"
#include "absl/strings/match.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/types.h"
#include "riegeli/endian/endian_reading.h"
#include "utils/media_type_assessor.h"

namespace credentio {

namespace {

constexpr size_t kMaxPullBytes = 4096;

// Media types for BMFF files.
constexpr absl::string_view kBmffMediaTypeMp4Video = "video/mp4";
constexpr absl::string_view kBmffMediaTypeMp4Audio = "audio/mp4";
constexpr absl::string_view kBmffMediaTypeQuickTime = "video/quicktime";
constexpr absl::string_view kBmffMediaTypeHeic = "image/heic";
constexpr absl::string_view kBmffMediaTypeHeif = "image/heif";
constexpr absl::string_view kBmffMediaTypeAvif = "image/avif";

// File extensions for BMFF files.
constexpr absl::string_view kBmffExtensionMov = "mov";
constexpr absl::string_view kBmffExtensionMp4 = "mp4";
constexpr absl::string_view kBmffExtensionM4a = "m4a";
constexpr absl::string_view kBmffExtensionM4b = "m4b";
constexpr absl::string_view kBmffExtensionHeic = "heic";
constexpr absl::string_view kBmffExtensionHeix = "heix";
constexpr absl::string_view kBmffExtensionHeim = "heim";
constexpr absl::string_view kBmffExtensionHeis = "heis";
constexpr absl::string_view kBmffExtensionAvif = "avif";
constexpr absl::string_view kBmffExtensionAvis = "avis";
constexpr absl::string_view kBmffExtensionHeif = "heif";

// Registry of file extensions to media types for BMFF.
constexpr MediaTypeProcessor::ExtensionRegistryEntry kBmffRegistry[] = {
    {.extension = kBmffExtensionMov,
     .default_media_type = kBmffMediaTypeQuickTime},
    {.extension = kBmffExtensionMp4,
     .default_media_type = kBmffMediaTypeMp4Video},
    {.extension = kBmffExtensionM4a,
     .default_media_type = kBmffMediaTypeMp4Audio},
    {.extension = kBmffExtensionM4b,
     .default_media_type = kBmffMediaTypeMp4Audio},
    {.extension = kBmffExtensionHeic, .default_media_type = kBmffMediaTypeHeic},
    {.extension = kBmffExtensionHeix, .default_media_type = kBmffMediaTypeHeic},
    {.extension = kBmffExtensionHeim, .default_media_type = kBmffMediaTypeHeic},
    {.extension = kBmffExtensionHeis, .default_media_type = kBmffMediaTypeHeic},
    {.extension = kBmffExtensionAvif, .default_media_type = kBmffMediaTypeAvif},
    {.extension = kBmffExtensionAvis, .default_media_type = kBmffMediaTypeAvif},
    {.extension = kBmffExtensionHeif, .default_media_type = kBmffMediaTypeHeif},
};

std::optional<absl::string_view> SpecificMediaTypeForBmffBrand(
    absl::string_view brand) {
  if (brand == "qt  ") {
    return kBmffMediaTypeQuickTime;
  }
  if (brand == "M4A " || brand == "M4B ") {
    return kBmffMediaTypeMp4Audio;
  }
  if (brand == "heic" || brand == "heix" || brand == "heim" ||
      brand == "heis") {
    return kBmffMediaTypeHeic;
  }
  if (brand == "avif" || brand == "avis") {
    return kBmffMediaTypeAvif;
  }
  if (brand == "heif") {
    return kBmffMediaTypeHeif;
  }
  if (absl::StartsWith(brand, "mp4") || absl::StartsWith(brand, "iso")) {
    return kBmffMediaTypeMp4Video;
  }
  return std::nullopt;
}

struct BmffBoxInfo {
  uint64_t offset_from_position = 0;
  uint64_t header_size = 0;
  uint64_t box_size = 0;
  std::array<char, 4> type = {};

  constexpr absl::string_view type_view() const ABSL_ATTRIBUTE_LIFETIME_BOUND {
    return absl::string_view(type.data(), type.size());
  }
};

std::optional<absl::string_view> SeekToAnalyzeFtyp(riegeli::Reader& input,
                                                   const BmffBoxInfo& box_info);

std::optional<absl::string_view> AnalyzeFtypForMediaType(
    riegeli::Reader& input, const BmffBoxInfo& box_info) {
  if (box_info.box_size < box_info.header_size + 8) {
    // Not enough bytes in the ftyp box for a major brand and version.
    return std::nullopt;
  }
  uint64_t major_brand_offset_from_position =
      box_info.offset_from_position + box_info.header_size;

  if (major_brand_offset_from_position + 8 > kMaxPullBytes) {
    // Need to seek to determine major brand
    return SeekToAnalyzeFtyp(input, box_info);
  }

  uint64_t buffered_inspect_end = std::min<uint64_t>(
      box_info.offset_from_position + box_info.box_size, kMaxPullBytes);
  if (!input.Pull(static_cast<size_t>(buffered_inspect_end))) {
    return std::nullopt;
  }

  absl::string_view major_brand(
      input.cursor() + major_brand_offset_from_position, 4);
  auto media_type = SpecificMediaTypeForBmffBrand(major_brand);
  if (media_type.has_value()) {
    return media_type;
  }
  bool saw_generic_heif = (major_brand == "mif1" || major_brand == "msf1");

  // The compatibility list starts 8 bytes into the ftyp payload.
  uint64_t compat_start = major_brand_offset_from_position + 8;
  uint64_t compat_end = box_info.offset_from_position + box_info.box_size;

  while ((compat_start + 4) <= buffered_inspect_end) {
    const absl::string_view compat(input.cursor() + compat_start, 4);
    if (auto specific = SpecificMediaTypeForBmffBrand(compat);
        specific.has_value()) {
      return specific;
    }
    if (compat == "mif1" || compat == "msf1") {
      saw_generic_heif = true;
    }
    compat_start += 4;
  }

  if (compat_start + 4 > compat_end || !input.SupportsRandomAccess()) {
    // We've inspected the entire box or cannot seek, return result.
    if (saw_generic_heif) {
      return kBmffMediaTypeHeif;
    }
    return std::nullopt;
  }

  uint64_t starting_position = input.pos();
  uint64_t compat_end_offset = starting_position + compat_end;
  if (!input.Skip(compat_start)) {
    input.Seek(starting_position);
    return std::nullopt;
  }

  while (input.pos() + 4 <= compat_end_offset) {
    if (!input.Pull(4)) {
      input.Seek(starting_position);
      return std::nullopt;
    }
    const absl::string_view compat(input.cursor(), 4);
    if (std::optional<absl::string_view> specific =
            SpecificMediaTypeForBmffBrand(compat);
        specific.has_value()) {
      media_type = specific;
      break;
    }
    if (compat == "mif1" || compat == "msf1") {
      saw_generic_heif = true;
    }
    if (!input.Skip(4)) {
      input.Seek(starting_position);
      return std::nullopt;
    }
  }
  if (!input.Seek(starting_position)) {
    // Failed to seek back to the starting position.
    return std::nullopt;
  }
  if (media_type.has_value()) {
    return media_type;
  }
  if (saw_generic_heif) {
    return kBmffMediaTypeHeif;
  }
  return std::nullopt;
}

std::optional<absl::string_view> SeekToAnalyzeFtyp(
    riegeli::Reader& input, const BmffBoxInfo& box_info) {
  if (!input.SupportsRandomAccess()) {
    return std::nullopt;
  }
  uint64_t starting_position = input.pos();
  uint64_t ftyp_offset = starting_position + box_info.offset_from_position;
  if (!input.Seek(ftyp_offset)) {
    return std::nullopt;
  }
  auto media_type =
      AnalyzeFtypForMediaType(input, {.offset_from_position = 0,
                                      .header_size = box_info.header_size,
                                      .box_size = box_info.box_size,
                                      .type = box_info.type});
  if (!input.Seek(starting_position)) {
    return std::nullopt;
  }
  return media_type;
}

std::optional<BmffBoxInfo> PeekBmffBoxInfo(riegeli::Reader& input,
                                           uint64_t offset,
                                           std::optional<uint64_t> file_size) {
  if (!input.Pull(static_cast<size_t>(offset + 8))) {
    // Couldn't peek at the next eight bytes.
    return std::nullopt;
  }
  uint64_t header_size = 8;
  uint64_t box_size = riegeli::ReadBigEndian<uint32_t>(input.cursor() + offset);
  if (box_size == 1) {
    if (!input.Pull(static_cast<size_t>(offset + 16))) {
      // Couldn't peek at the large box size.
      return std::nullopt;
    }
    box_size = riegeli::ReadBigEndian<uint64_t>(input.cursor() + offset + 8);
    header_size += 8;
  }
  if (box_size < header_size) {
    // Box size is smaller than header size, or unbounded, invalid.
    return std::nullopt;
  }
  if (offset > std::numeric_limits<uint64_t>::max() - input.pos()) {
    return std::nullopt;
  }
  const uint64_t box_start = input.pos() + offset;
  if (box_size > std::numeric_limits<uint64_t>::max() - box_start) {
    return std::nullopt;
  }
  if (file_size.has_value() && box_start + box_size > *file_size) {
    // Box is larger than the known input size, file is corrupt.
    return std::nullopt;
  }
  std::array<char, 4> type;
  std::memcpy(type.data(), input.cursor() + offset + 4, type.size());
  return BmffBoxInfo{
      .offset_from_position = offset,
      .header_size = header_size,
      .box_size = box_size,
      .type = type,
  };
}

}  // namespace

bool BmffAssessor::IsSupported(riegeli::Reader& input) const {
  return DetermineMediaType(input).has_value();
}

absl::Span<const MediaTypeProcessor::ExtensionRegistryEntry>
BmffAssessor::GetExtensionRegistry() const {
  return kBmffRegistry;
}

std::optional<absl::string_view> BmffAssessor::DetermineMediaType(
    riegeli::Reader& asset) const {
  std::optional<riegeli::Position> size =
      asset.SupportsSize() ? asset.Size() : std::nullopt;

  if (!asset.Pull(8, kMaxPullBytes)) {
    // Will ensure that at least 8 bytes are available for reading.
    return std::nullopt;
  }

  const riegeli::Position start_pos = asset.pos();
  std::optional<absl::string_view> media_type = std::nullopt;
  uint64_t next_offset = 0;
  while (true) {
    const std::optional<BmffBoxInfo> box_info =
        PeekBmffBoxInfo(asset, next_offset, size);
    if (!box_info.has_value()) {
      break;
    }
    if (box_info->type_view() == "moov") {
      media_type = kBmffMediaTypeQuickTime;
      break;
    }
    if (box_info->type_view() == "ftyp") {
      media_type = AnalyzeFtypForMediaType(asset, *box_info);
      break;
    }
    next_offset = box_info->offset_from_position + box_info->box_size;

    if (next_offset > kMaxPullBytes - 8) {
      if (!asset.SupportsRandomAccess() || !size.has_value()) {
        // Next box will exceed the pull buffer and we can't seek, quit here.
        break;
      }
      if (!asset.Skip(next_offset)) {
        break;
      }
      next_offset = 0;
    }
  }

  if (asset.pos() != start_pos && !asset.Seek(start_pos)) {
    return std::nullopt;
  }

  return media_type;
}

}  // namespace credentio
