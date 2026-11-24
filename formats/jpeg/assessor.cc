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

#include "formats/jpeg/assessor.h"

#include <optional>

#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "riegeli/bytes/reader.h"
#include "utils/media_type_assessor.h"

namespace credentio {

namespace {

// Media type for JPEG.
constexpr absl::string_view kJpegMediaType = "image/jpeg";

// File extensions for JPEG.
constexpr absl::string_view kJpegExtensionJpeg = "jpeg";
constexpr absl::string_view kJpegExtensionJpg = "jpg";

// JPEG files start with the bytes \xff\xd8\xff.
constexpr absl::string_view kJpegStartingBytes = "\xff\xd8\xff";

// Registry of file extensions to media types for JPEG.
constexpr MediaTypeProcessor::ExtensionRegistryEntry kJpegRegistry[] = {
    {.extension = kJpegExtensionJpeg, .default_media_type = kJpegMediaType},
    {.extension = kJpegExtensionJpg, .default_media_type = kJpegMediaType},
};

}  // namespace

bool JpegAssessor::IsSupported(riegeli::Reader& input) const {
  return DetermineMediaType(input).has_value();
}

absl::Span<const MediaTypeProcessor::ExtensionRegistryEntry>
JpegAssessor::GetExtensionRegistry() const {
  return kJpegRegistry;
}

std::optional<absl::string_view> JpegAssessor::DetermineMediaType(
    riegeli::Reader& asset) const {
  if (!asset.Pull(kJpegStartingBytes.size())) {
    return std::nullopt;
  }
  if (absl::string_view(asset.cursor(), kJpegStartingBytes.size()) ==
      kJpegStartingBytes) {
    return kJpegMediaType;
  }
  return std::nullopt;
}

}  // namespace credentio
