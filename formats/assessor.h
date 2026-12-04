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

#ifndef THIRD_PARTY_CREDENTIO_FORMATS_ASSESSOR_H_
#define THIRD_PARTY_CREDENTIO_FORMATS_ASSESSOR_H_

#include <optional>

#include "absl/strings/string_view.h"
#include "riegeli/bytes/reader.h"

namespace credentio {

// FormatAssessors determine if a given asset is applicable.
class FormatAssessor {
 public:
  virtual ~FormatAssessor() = default;

  // Returns true if the supplied asset is supported. Returns false if the
  // supplied asset is not supported or if there was an error reading the asset.
  virtual bool IsSupported(riegeli::Reader& input) const = 0;

  // Returns the canonical media type of `input` if it can be determined, or
  // `std::nullopt` otherwise. Any returned `absl::string_view` must remain
  // valid for at least the lifetime of this `FormatAssessor`. The reader's
  // position is not modified.
  virtual std::optional<absl::string_view> DetermineMediaType(
      riegeli::Reader& input) const {
    return std::nullopt;
  }
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_FORMATS_ASSESSOR_H_
