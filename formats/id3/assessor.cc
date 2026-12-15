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

#include "formats/id3/assessor.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>

#include "absl/strings/match.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "formats/id3/constants.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/types.h"
#include "utils/media_type_assessor.h"

namespace credentio {
namespace {

constexpr size_t kId3TagHeaderSize = 10;
constexpr size_t kMaxPullBytes = 4096;

constexpr absl::string_view kFlacSignature = "fLaC";

constexpr absl::string_view kId3MediaTypeMp3 = "audio/mpeg";
constexpr absl::string_view kId3MediaTypeFlac = "audio/flac";

// File extensions for ID3.
constexpr absl::string_view kId3ExtensionMp3 = "mp3";
constexpr absl::string_view kId3ExtensionFlac = "flac";

// Registry of file extensions to media types for ID3.
constexpr MediaTypeProcessor::ExtensionRegistryEntry kId3Registry[] = {
    {.extension = kId3ExtensionMp3, .default_media_type = kId3MediaTypeMp3},
    {.extension = kId3ExtensionFlac, .default_media_type = kId3MediaTypeFlac},
};

enum class InitialHeaderMatch {
  kUnsupported,
  kMp3,
  kFlac,
  kId3v2Tag,
};

// Returns true if the leading bytes start with an MPEG-1, MPEG-2, or MPEG-2.5
// Layer III frame sync header:
// https://en.wikipedia.org/wiki/MPEG_audio_layer_3#Header
bool StartsWithMp3FrameSync(absl::string_view prefix4) {
  const uint8_t b0 = static_cast<uint8_t>(prefix4[0]);
  const uint8_t b1 = static_cast<uint8_t>(prefix4[1]);
  return b0 == 0xFF && (b1 & 0xE6) == 0xE2 && (b1 & 0x18) != 0x08;
}

InitialHeaderMatch InspectInitialHeader(riegeli::Reader& asset) {
  if (!asset.Pull(4)) {
    return InitialHeaderMatch::kUnsupported;
  }

  const absl::string_view prefix4(asset.cursor(), 4);
  if (prefix4 == kFlacSignature) {
    return InitialHeaderMatch::kFlac;
  }
  if (StartsWithMp3FrameSync(prefix4)) {
    return InitialHeaderMatch::kMp3;
  }
  if (!absl::StartsWith(prefix4, "ID3")) {
    return InitialHeaderMatch::kUnsupported;
  }

  if (!asset.Pull(kId3TagHeaderSize)) {
    return InitialHeaderMatch::kUnsupported;
  }

  const absl::string_view id_and_version(asset.cursor(), 5);
  if (id_and_version != absl::string_view(kId3FileIdentifierAndVersionV23, 5) &&
      id_and_version != absl::string_view(kId3FileIdentifierAndVersionV24, 5)) {
    return InitialHeaderMatch::kUnsupported;
  }

  const uint8_t s0 = static_cast<uint8_t>(asset.cursor()[6]);
  const uint8_t s1 = static_cast<uint8_t>(asset.cursor()[7]);
  const uint8_t s2 = static_cast<uint8_t>(asset.cursor()[8]);
  const uint8_t s3 = static_cast<uint8_t>(asset.cursor()[9]);
  if (((s0 | s1 | s2 | s3) & 0x80) != 0) {
    return InitialHeaderMatch::kUnsupported;
  }

  return InitialHeaderMatch::kId3v2Tag;
}

}  // namespace

bool Id3Assessor::IsSupported(riegeli::Reader& input) const {
  return InspectInitialHeader(input) != InitialHeaderMatch::kUnsupported;
}

absl::Span<const MediaTypeProcessor::ExtensionRegistryEntry>
Id3Assessor::GetExtensionRegistry() const {
  return kId3Registry;
}

std::optional<absl::string_view> Id3Assessor::DetermineMediaType(
    riegeli::Reader& asset) const {
  switch (InspectInitialHeader(asset)) {
    case InitialHeaderMatch::kUnsupported:
      return std::nullopt;
    case InitialHeaderMatch::kFlac:
      return kId3MediaTypeFlac;
    case InitialHeaderMatch::kMp3:
      return kId3MediaTypeMp3;
    case InitialHeaderMatch::kId3v2Tag:
      break;
  }

  const uint8_t major_version = static_cast<uint8_t>(asset.cursor()[3]);
  const uint8_t flags = static_cast<uint8_t>(asset.cursor()[5]);
  const uint8_t s0 = static_cast<uint8_t>(asset.cursor()[6]);
  const uint8_t s1 = static_cast<uint8_t>(asset.cursor()[7]);
  const uint8_t s2 = static_cast<uint8_t>(asset.cursor()[8]);
  const uint8_t s3 = static_cast<uint8_t>(asset.cursor()[9]);

  const uint64_t tag_size =
      (static_cast<uint64_t>(s0) << 21) | (static_cast<uint64_t>(s1) << 14) |
      (static_cast<uint64_t>(s2) << 7) | static_cast<uint64_t>(s3);
  // ID3v2.4 flag bit 4 (0x10) indicates a 10-byte footer following the tag.
  const uint64_t header_and_footer_size =
      (major_version == 4 && (flags & 0x10) != 0) ? 20 : 10;
  const uint64_t post_id3_rel_offset = header_and_footer_size + tag_size;

  // An ID3v2 tag may precede either an MP3 or a FLAC stream.
  if (post_id3_rel_offset + kFlacSignature.size() <= kMaxPullBytes) {
    if (asset.Pull(
            static_cast<size_t>(post_id3_rel_offset + kFlacSignature.size()))) {
      if (absl::string_view(asset.cursor() + post_id3_rel_offset,
                            kFlacSignature.size()) == kFlacSignature) {
        return kId3MediaTypeFlac;
      }
      return kId3MediaTypeMp3;
    }
    if (!asset.ok()) {
      return std::nullopt;
    }
    return kId3MediaTypeMp3;
  }

  if (!asset.SupportsRandomAccess()) {
    return kId3MediaTypeMp3;
  }

  const riegeli::Position starting_position = asset.pos();
  if (post_id3_rel_offset + kFlacSignature.size() >
      std::numeric_limits<riegeli::Position>::max() - starting_position) {
    return kId3MediaTypeMp3;
  }
  if (asset.SupportsSize()) {
    const std::optional<riegeli::Position> size = asset.Size();
    if (!size.has_value()) {
      return std::nullopt;
    }
    if (starting_position + post_id3_rel_offset + kFlacSignature.size() >
        *size) {
      return kId3MediaTypeMp3;
    }
  }

  bool is_flac = false;
  if (asset.Seek(starting_position + post_id3_rel_offset) &&
      asset.Pull(kFlacSignature.size())) {
    is_flac = absl::string_view(asset.cursor(), kFlacSignature.size()) ==
              kFlacSignature;
  }
  const bool reader_ok = asset.ok();
  if (!asset.Seek(starting_position) || asset.pos() != starting_position ||
      !reader_ok) {
    return std::nullopt;
  }
  return is_flac ? kId3MediaTypeFlac : kId3MediaTypeMp3;
}

}  // namespace credentio
