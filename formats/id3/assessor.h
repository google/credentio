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

#ifndef THIRD_PARTY_CREDENTIO_FORMATS_ID3_ASSESSOR_H_
#define THIRD_PARTY_CREDENTIO_FORMATS_ID3_ASSESSOR_H_

#include <optional>

#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "formats/assessor.h"
#include "riegeli/bytes/reader.h"
#include "utils/format_type.h"
#include "utils/media_type_assessor.h"

namespace credentio {

// Assessor for the ID3-compatible audio format.
class Id3Assessor final : public FormatAssessor, public MediaTypeProcessor {
 public:
  // Returns true if the supplied asset is supported.
  bool IsSupported(riegeli::Reader& input) const override;

  FormatType GetFormatType() const override { return FormatType::kId3; }

  absl::Span<const MediaTypeProcessor::ExtensionRegistryEntry>
  GetExtensionRegistry() const override;

  std::optional<absl::string_view> DetermineMediaType(
      riegeli::Reader& asset) const override;
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_FORMATS_ID3_ASSESSOR_H_
