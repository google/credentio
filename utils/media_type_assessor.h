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

#ifndef THIRD_PARTY_CREDENTIO_UTILS_MEDIA_TYPE_ASSESSOR_H_
#define THIRD_PARTY_CREDENTIO_UTILS_MEDIA_TYPE_ASSESSOR_H_

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "absl/container/flat_hash_map.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "riegeli/bytes/reader.h"
#include "utils/format_type.h"

namespace credentio {

class MediaTypeProcessor {
 public:
  struct ExtensionRegistryEntry {
    absl::string_view extension;
    absl::string_view default_media_type;
    absl::Span<const absl::string_view> alternative_media_types = {};
  };

  virtual ~MediaTypeProcessor() = default;

  // Returns the format type designated to handle assets detected by this
  // processor, this is the internal representation not the media type itself.
  virtual FormatType GetFormatType() const = 0;

  // Returns a registry of file extensions to media types for this processor.
  virtual absl::Span<const ExtensionRegistryEntry> GetExtensionRegistry()
      const = 0;

  // Returns the media type of the given asset, if it can be determined.
  // Otherwise, returns std::nullopt.
  //
  // The reader's position is not modified.
  virtual std::optional<absl::string_view> DetermineMediaType(
      riegeli::Reader& asset) const = 0;
};

class MediaTypeAssessor {
 public:
  explicit MediaTypeAssessor(
      std::vector<std::unique_ptr<MediaTypeProcessor>> processors);

  ~MediaTypeAssessor() = default;

  std::optional<absl::string_view> DetermineMediaType(
      absl::string_view filename) const;

  absl::StatusOr<std::optional<absl::string_view>> DetermineMediaType(
      riegeli::Reader& asset) const;

  FormatType DetermineFormatType(absl::string_view media_type) const;

 private:
  std::vector<std::unique_ptr<MediaTypeProcessor>> processors_;
  absl::flat_hash_map<std::string, absl::string_view> extension_to_media_type_;
  absl::flat_hash_map<absl::string_view, FormatType> media_type_to_format_type_;
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_UTILS_MEDIA_TYPE_ASSESSOR_H_
