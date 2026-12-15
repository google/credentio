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

#include "formats/zip/assessor.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>

#include "absl/strings/match.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "formats/zip/constants.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/types.h"
#include "riegeli/endian/endian_reading.h"
#include "utils/media_type_assessor.h"

namespace credentio {
namespace {

constexpr size_t kMaxPullBytes = 4096;
constexpr int kMaxZipLocalHeaders = 32;
constexpr uint16_t kMaxCentralDirectoryEntries = 512;
constexpr uint16_t kZipDataDescriptorFlag = 0x0008;

// Media types for OOXML ZIP files.
constexpr absl::string_view kZipMediaTypePptx =
    "application/"
    "vnd.openxmlformats-officedocument.presentationml.presentation";
constexpr absl::string_view kZipMediaTypeDocx =
    "application/"
    "vnd.openxmlformats-officedocument.wordprocessingml.document";
constexpr absl::string_view kZipMediaTypeXlsx =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

// File extensions for OOXML ZIP files.
constexpr absl::string_view kZipExtensionPptx = "pptx";
constexpr absl::string_view kZipExtensionDocx = "docx";
constexpr absl::string_view kZipExtensionXlsx = "xlsx";

// Registry of file extensions to media types for ZIP.
constexpr MediaTypeProcessor::ExtensionRegistryEntry kZipRegistry[] = {
    {.extension = kZipExtensionPptx, .default_media_type = kZipMediaTypePptx},
    {.extension = kZipExtensionDocx, .default_media_type = kZipMediaTypeDocx},
    {.extension = kZipExtensionXlsx, .default_media_type = kZipMediaTypeXlsx},
};

std::optional<absl::string_view> MatchOoxmlFilename(
    absl::string_view filename) {
  if (absl::StartsWith(filename, "ppt/")) {
    return kZipMediaTypePptx;
  }
  if (absl::StartsWith(filename, "word/")) {
    return kZipMediaTypeDocx;
  }
  if (absl::StartsWith(filename, "xl/")) {
    return kZipMediaTypeXlsx;
  }
  return std::nullopt;
}

std::optional<absl::string_view> FindOoxmlInCentralDirectory(
    riegeli::Reader& input, riegeli::Position archive_start,
    riegeli::Position archive_size) {
  const riegeli::Position tail_len =
      std::min<riegeli::Position>(archive_size, kEocdRecordSize + 1024);
  if (!input.Seek(archive_start + archive_size - tail_len)) {
    return std::nullopt;
  }
  input.Pull(static_cast<size_t>(tail_len));
  if (!input.ok() || input.available() < static_cast<size_t>(kEocdRecordSize)) {
    return std::nullopt;
  }

  int64_t eocd_pos = -1;
  for (int64_t pos = static_cast<int64_t>(input.available()) - kEocdRecordSize;
       pos >= 0; --pos) {
    if (absl::string_view(input.cursor() + pos,
                          kZipEndOfCentralDirectorySignature.size()) ==
        kZipEndOfCentralDirectorySignature) {
      const uint16_t comment_len =
          riegeli::ReadLittleEndian<uint16_t>(input.cursor() + pos + 20);
      if (static_cast<size_t>(pos + kEocdRecordSize + comment_len) ==
          input.available()) {
        eocd_pos = pos;
        break;
      }
    }
  }
  if (eocd_pos < 0) {
    return std::nullopt;
  }

  const char* eocd = input.cursor() + eocd_pos;
  const uint16_t total_entries = riegeli::ReadLittleEndian<uint16_t>(eocd + 10);
  const uint32_t cd_offset = riegeli::ReadLittleEndian<uint32_t>(eocd + 16);
  if (cd_offset == 0xFFFFFFFFu || cd_offset >= archive_size) {
    return std::nullopt;
  }

  riegeli::Position entry_pos = archive_start + cd_offset;
  const uint16_t entries_to_scan =
      std::min<uint16_t>(total_entries, kMaxCentralDirectoryEntries);
  for (uint16_t i = 0; i < entries_to_scan; ++i) {
    if (entry_pos + kCentralDirectoryHeaderFixedSize >
            archive_start + archive_size ||
        !input.Seek(entry_pos) ||
        !input.Pull(kCentralDirectoryHeaderFixedSize)) {
      break;
    }
    const char* hdr = input.cursor();
    if (absl::string_view(hdr, kZipCentralDirectorySignature.size()) !=
        kZipCentralDirectorySignature) {
      break;
    }
    const uint16_t filename_len = riegeli::ReadLittleEndian<uint16_t>(hdr + 28);
    const uint16_t extra_len = riegeli::ReadLittleEndian<uint16_t>(hdr + 30);
    const uint16_t comment_len = riegeli::ReadLittleEndian<uint16_t>(hdr + 32);
    const size_t header_with_name =
        static_cast<size_t>(kCentralDirectoryHeaderFixedSize) + filename_len;
    if (header_with_name > kMaxPullBytes || !input.Pull(header_with_name)) {
      break;
    }
    const absl::string_view filename(
        input.cursor() + kCentralDirectoryHeaderFixedSize, filename_len);
    if (std::optional<absl::string_view> match = MatchOoxmlFilename(filename);
        match.has_value()) {
      return match;
    }
    entry_pos += header_with_name + extra_len + comment_len;
  }
  return std::nullopt;
}

}  // namespace

bool ZipAssessor::IsSupported(riegeli::Reader& input) const {
  return DetermineMediaType(input).has_value();
}

absl::Span<const MediaTypeProcessor::ExtensionRegistryEntry>
ZipAssessor::GetExtensionRegistry() const {
  return kZipRegistry;
}

std::optional<absl::string_view> ZipAssessor::DetermineMediaType(
    riegeli::Reader& asset) const {
  if (!asset.Pull(kZipLocalFileHeaderSignature.size())) {
    return std::nullopt;
  }
  if (absl::string_view(asset.cursor(), kZipLocalFileHeaderSignature.size()) !=
      kZipLocalFileHeaderSignature) {
    return std::nullopt;
  }

  uint64_t offset = 0;
  for (int i = 0; i < kMaxZipLocalHeaders; ++i) {
    if (offset + kLocalFileHeaderFixedSize > kMaxPullBytes ||
        !asset.Pull(static_cast<size_t>(offset + kLocalFileHeaderFixedSize))) {
      break;
    }
    const char* hdr = asset.cursor() + offset;
    if (absl::string_view(hdr, kZipLocalFileHeaderSignature.size()) !=
        kZipLocalFileHeaderSignature) {
      break;
    }
    const uint16_t flags = riegeli::ReadLittleEndian<uint16_t>(hdr + 6);
    const uint32_t compressed_size =
        riegeli::ReadLittleEndian<uint32_t>(hdr + 18);
    const uint16_t filename_len = riegeli::ReadLittleEndian<uint16_t>(hdr + 26);
    const uint16_t extra_len = riegeli::ReadLittleEndian<uint16_t>(hdr + 28);

    const uint64_t filename_end =
        offset + kLocalFileHeaderFixedSize + filename_len;
    if (filename_end > kMaxPullBytes ||
        !asset.Pull(static_cast<size_t>(filename_end))) {
      break;
    }
    const absl::string_view filename(
        asset.cursor() + offset + kLocalFileHeaderFixedSize, filename_len);
    if (std::optional<absl::string_view> match = MatchOoxmlFilename(filename);
        match.has_value()) {
      return match;
    }

    if ((flags & kZipDataDescriptorFlag) != 0 ||
        compressed_size == 0xFFFFFFFFu) {
      break;
    }
    const uint64_t next_offset = filename_end + extra_len + compressed_size;
    if (next_offset <= offset || next_offset > kMaxPullBytes) {
      break;
    }
    offset = next_offset;
  }
  if (!asset.ok()) {
    return std::nullopt;
  }

  if (asset.SupportsRandomAccess() && asset.SupportsSize()) {
    const riegeli::Position starting_position = asset.pos();
    const std::optional<riegeli::Position> total_size = asset.Size();
    if (total_size.has_value() &&
        *total_size >= starting_position + kEocdRecordSize) {
      const std::optional<absl::string_view> match =
          FindOoxmlInCentralDirectory(asset, starting_position,
                                      *total_size - starting_position);
      if (!asset.Seek(starting_position) || asset.pos() != starting_position ||
          !asset.ok()) {
        return std::nullopt;
      }
      return match;
    }
  }
  return std::nullopt;
}

}  // namespace credentio
