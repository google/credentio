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

#include "formats/riff/assessor.h"

#include <optional>

#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "formats/riff/constants.h"
#include "riegeli/bytes/reader.h"
#include "utils/media_type_assessor.h"

namespace credentio {
namespace {

// Media types for RIFF.
constexpr absl::string_view kRiffMediaTypeWebp = "image/webp";
constexpr absl::string_view kRiffMediaTypeWav = "audio/wav";
constexpr absl::string_view kRiffMediaTypeAvi = "video/x-msvideo";

// File extensions for RIFF.
constexpr absl::string_view kRiffExtensionWebp = "webp";
constexpr absl::string_view kRiffExtensionWav = "wav";
constexpr absl::string_view kRiffExtensionAvi = "avi";

// Registry of file extensions to media types for RIFF.
constexpr MediaTypeProcessor::ExtensionRegistryEntry kRiffRegistry[] = {
    {.extension = kRiffExtensionWebp, .default_media_type = kRiffMediaTypeWebp},
    {.extension = kRiffExtensionWav, .default_media_type = kRiffMediaTypeWav},
    {.extension = kRiffExtensionAvi, .default_media_type = kRiffMediaTypeAvi},
};

}  // namespace

bool RiffAssessor::IsSupported(riegeli::Reader& input) const {
  return DetermineMediaType(input).has_value();
}

absl::Span<const MediaTypeProcessor::ExtensionRegistryEntry>
RiffAssessor::GetExtensionRegistry() const {
  return kRiffRegistry;
}

std::optional<absl::string_view> RiffAssessor::DetermineMediaType(
    riegeli::Reader& asset) const {
  if (!asset.Pull(kRiffIdSize + kRiffSizeSize + kRiffFormSize)) {
    return std::nullopt;
  }

  if (absl::string_view(asset.cursor(), kRiffIdSize) != "RIFF") {
    return std::nullopt;
  }

  absl::string_view form_type(asset.cursor() + kRiffIdSize + kRiffSizeSize,
                              kRiffFormSize);
  if (form_type == "WEBP") {
    return kRiffMediaTypeWebp;
  }
  if (form_type == "WAVE") {
    return kRiffMediaTypeWav;
  }
  if (form_type == "AVI ") {
    return kRiffMediaTypeAvi;
  }
  return std::nullopt;
}

}  // namespace credentio
