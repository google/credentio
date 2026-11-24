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

#include "utils/media_type_assessor.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/ascii.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "riegeli/bytes/reader.h"
#include "utils/format_type.h"

namespace credentio {

namespace {

// Returns the part of the filename after the final ".", or an empty string if
// the filename does not have a ".".
absl::string_view GetFileExtension(absl::string_view filename) {
  auto dot_pos = filename.rfind('.');
  if (dot_pos == absl::string_view::npos) return "";
  return filename.substr(dot_pos + 1);
}

}  // namespace

MediaTypeAssessor::MediaTypeAssessor(
    std::vector<std::unique_ptr<MediaTypeProcessor>> processors)
    : processors_(std::move(processors)) {
  for (const auto& processor : processors_) {
    for (const auto& entry : processor->GetExtensionRegistry()) {
      extension_to_media_type_.insert(
          {absl::AsciiStrToLower(entry.extension), entry.default_media_type});

      media_type_to_format_type_.insert(
          {entry.default_media_type, processor->GetFormatType()});
      for (const auto& alternative_media_type : entry.alternative_media_types) {
        media_type_to_format_type_.insert(
            {alternative_media_type, processor->GetFormatType()});
      }
    }
  }
}

std::optional<absl::string_view> MediaTypeAssessor::DetermineMediaType(
    absl::string_view filename) const {
  std::string extension = absl::AsciiStrToLower(GetFileExtension(filename));
  auto it = extension_to_media_type_.find(extension);
  if (it != extension_to_media_type_.end()) {
    return it->second;
  }
  return std::nullopt;
}

absl::StatusOr<std::optional<absl::string_view>>
MediaTypeAssessor::DetermineMediaType(riegeli::Reader& asset) const {
  if (!asset.ok()) {
    return asset.StatusOrAnnotate(absl::InvalidArgumentError(
        "Cannot determine media type from an invalid reader"));
  }

  for (const std::unique_ptr<MediaTypeProcessor>& processor : processors_) {
    auto media_type = processor->DetermineMediaType(asset);
    if (!asset.ok()) {
      return asset.StatusOrAnnotate(absl::InternalError(
          absl::StrCat("Source reader failed while determining media type: ",
                       processor->GetFormatType())));
    }
    if (media_type.has_value()) {
      return media_type;
    }
  }
  return std::nullopt;
}

FormatType MediaTypeAssessor::DetermineFormatType(
    absl::string_view media_type) const {
  auto it = media_type_to_format_type_.find(media_type);
  if (it != media_type_to_format_type_.end()) {
    return it->second;
  }
  return FormatType::kUnknown;
}

}  // namespace credentio
