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

#include "formats/tiff/assessor.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>

#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "formats/tiff/constants.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/types.h"
#include "riegeli/endian/endian_reading.h"
#include "utils/media_type_assessor.h"

namespace credentio {
namespace {

// Maximum number of bytes to pull from the asset when operating without
// consuming bytes.
constexpr size_t kMaxPullBytes = 4096;

// Media types for TIFF.
constexpr absl::string_view kTiffMediaType = "image/tiff";
constexpr absl::string_view kTiffMediaTypeDng = "image/x-adobe-dng";

// Headers for TIFF.
constexpr absl::string_view kTiffHeaderBigEndian("\x4d\x4d\x00\x2a", 4);
constexpr absl::string_view kTiffHeaderLittleEndian("\x49\x49\x2a\x00", 4);

// File extensions for TIFF.
constexpr absl::string_view kTiffExtensionTiff = "tiff";
constexpr absl::string_view kTiffExtensionTif = "tif";
constexpr absl::string_view kTiffExtensionDng = "dng";

// Registry of file extensions to media types for TIFF.
constexpr MediaTypeProcessor::ExtensionRegistryEntry kTiffRegistry[] = {
    {.extension = kTiffExtensionTiff, .default_media_type = kTiffMediaType},
    {.extension = kTiffExtensionTif, .default_media_type = kTiffMediaType},
    {.extension = kTiffExtensionDng, .default_media_type = kTiffMediaTypeDng},
};

}  // namespace

bool TiffAssessor::IsSupported(riegeli::Reader& input) const {
  // Ensure that we can read the header and the IFD offset.
  if (!input.Pull(kTiffHeaderBigEndian.size() + sizeof(uint32_t))) {
    return false;
  }
  absl::string_view header =
      absl::string_view(input.cursor(), kTiffHeaderBigEndian.size());
  return header == kTiffHeaderBigEndian || header == kTiffHeaderLittleEndian;
}

absl::Span<const MediaTypeProcessor::ExtensionRegistryEntry>
TiffAssessor::GetExtensionRegistry() const {
  return kTiffRegistry;
}

std::optional<absl::string_view> TiffAssessor::DetermineMediaType(
    riegeli::Reader& asset) const {
  if (!IsSupported(asset)) {
    return std::nullopt;
  }

  // Ensure that we can read the header and the IFD offset.
  if (!asset.Pull(kTiffHeaderBigEndian.size() + sizeof(uint32_t))) {
    return std::nullopt;
  }
  const bool big_endian =
      absl::string_view(asset.cursor(), kTiffHeaderBigEndian.size()) ==
      kTiffHeaderBigEndian;
  const uint32_t ifd0_offset =
      big_endian ? riegeli::ReadBigEndian<uint32_t>(asset.cursor() + 4)
                 : riegeli::ReadLittleEndian<uint32_t>(asset.cursor() + 4);
  if (ifd0_offset < 8) {
    // IFD0 offset must be at least 8 bytes from the start of the file.
    return std::nullopt;
  }

  const uint64_t ifd_header_end =
      static_cast<uint64_t>(ifd0_offset) + sizeof(uint16_t);
  if (ifd_header_end <= kMaxPullBytes) {
    if (!asset.Pull(static_cast<size_t>(ifd_header_end))) {
      if (!asset.ok()) {
        return std::nullopt;
      }
      return kTiffMediaType;
    }

    const uint16_t entry_count =
        big_endian
            ? riegeli::ReadBigEndian<uint16_t>(asset.cursor() + ifd0_offset)
            : riegeli::ReadLittleEndian<uint16_t>(asset.cursor() + ifd0_offset);

    const uint64_t ifd_end_offset =
        ifd_header_end + static_cast<uint64_t>(entry_count) * kTiffIfdEntrySize;
    const size_t pull_target =
        static_cast<size_t>(std::min<uint64_t>(ifd_end_offset, kMaxPullBytes));
    const bool pulled_target = asset.Pull(pull_target);
    if (!asset.ok()) {
      return std::nullopt;
    }

    const size_t scan_end = std::min<size_t>(asset.available(), pull_target);
    for (size_t offset = static_cast<size_t>(ifd_header_end);
         offset + kTiffIfdEntrySize <= scan_end; offset += kTiffIfdEntrySize) {
      const uint16_t tag =
          big_endian
              ? riegeli::ReadBigEndian<uint16_t>(asset.cursor() + offset)
              : riegeli::ReadLittleEndian<uint16_t>(asset.cursor() + offset);
      if (tag == kTiffTagDngVersion) {
        return kTiffMediaTypeDng;
      }
    }

    if (ifd_end_offset <= kMaxPullBytes || !pulled_target) {
      // Scanned all available IFD0 entries without needing to seek past
      // kMaxPullBytes, and no DNG version tag was found.
      return kTiffMediaType;
    }
  }

  if (!asset.SupportsRandomAccess()) {
    // Cannot be sure it's not a DNG, without random access.
    return kTiffMediaType;
  }

  const riegeli::Position starting_position = asset.pos();
  if (ifd_header_end >
      std::numeric_limits<riegeli::Position>::max() - starting_position) {
    return kTiffMediaType;
  }
  if (asset.SupportsSize()) {
    const std::optional<riegeli::Position> size = asset.Size();
    if (!size.has_value()) {
      return std::nullopt;
    }
    if (starting_position + ifd_header_end > *size) {
      return kTiffMediaType;
    }
  }

  bool is_dng = false;
  if (asset.Seek(starting_position + ifd0_offset) &&
      asset.Pull(sizeof(uint16_t))) {
    const uint16_t entry_count =
        big_endian ? riegeli::ReadBigEndian<uint16_t>(asset.cursor())
                   : riegeli::ReadLittleEndian<uint16_t>(asset.cursor());
    asset.move_cursor(sizeof(uint16_t));
    for (uint16_t i = 0; i < entry_count; ++i) {
      if (!asset.Pull(kTiffIfdEntrySize)) {
        break;
      }
      const uint16_t tag =
          big_endian ? riegeli::ReadBigEndian<uint16_t>(asset.cursor())
                     : riegeli::ReadLittleEndian<uint16_t>(asset.cursor());
      asset.move_cursor(kTiffIfdEntrySize);
      if (tag == kTiffTagDngVersion) {
        is_dng = true;
        break;
      }
    }
  }
  const bool reader_ok = asset.ok();
  if (!asset.Seek(starting_position) || asset.pos() != starting_position ||
      !reader_ok) {
    return std::nullopt;
  }
  return is_dng ? kTiffMediaTypeDng : kTiffMediaType;
}

}  // namespace credentio
