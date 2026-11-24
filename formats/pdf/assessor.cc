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

#include "formats/pdf/assessor.h"

#include <optional>

#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "formats/pdf/constants.h"
#include "riegeli/bytes/reader.h"
#include "utils/media_type_assessor.h"

namespace credentio {

namespace {

// Media type for PDF.
constexpr absl::string_view kPdfMediaType = "application/pdf";

// File extension for PDF.
constexpr absl::string_view kPdfExtension = "pdf";

// Registry of file extensions to media types for PDF.
constexpr MediaTypeProcessor::ExtensionRegistryEntry kPdfRegistry[] = {
    {.extension = kPdfExtension, .default_media_type = kPdfMediaType},
};

}  // namespace

bool PdfAssessor::IsSupported(riegeli::Reader& input) const {
  return DetermineMediaType(input).has_value();
}

absl::Span<const MediaTypeProcessor::ExtensionRegistryEntry>
PdfAssessor::GetExtensionRegistry() const {
  return kPdfRegistry;
}

std::optional<absl::string_view> PdfAssessor::DetermineMediaType(
    riegeli::Reader& asset) const {
  if (!asset.Pull(kPdfFileHeader.size())) {
    return std::nullopt;
  }
  if (absl::string_view(asset.cursor(), kPdfFileHeader.size()) ==
      kPdfFileHeader) {
    return kPdfMediaType;
  }
  return std::nullopt;
}

}  // namespace credentio
