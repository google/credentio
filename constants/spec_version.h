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

#ifndef THIRD_PARTY_CREDENTIO_CONSTANTS_SPEC_VERSION_H_
#define THIRD_PARTY_CREDENTIO_CONSTANTS_SPEC_VERSION_H_

#include "absl/strings/str_cat.h"

namespace credentio {

enum class SpecVersion {
  kUnspecified = 0,
  kC2pa_2_2 = 20200,  // C2PA 2.2
  kC2pa_2_4 = 20400,  // C2PA 2.4
  // Experimental/incomplete C2PA 2.5 support.
  kC2pa_2_5_experimental = 20500,
};

template <typename Sink>
void AbslStringify(Sink& sink, SpecVersion version) {
  switch (version) {
    case SpecVersion::kUnspecified:
      sink.Append("unspecified");
      return;
    case SpecVersion::kC2pa_2_2:
      sink.Append("2.2.0");
      return;
    case SpecVersion::kC2pa_2_4:
      sink.Append("2.4.0");
      return;
    case SpecVersion::kC2pa_2_5_experimental:
      sink.Append("2.5.0");
      return;
  }
  sink.Append(absl::StrCat("UNKNOWN_SPEC_VERSION_", static_cast<int>(version)));
}

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_CONSTANTS_SPEC_VERSION_H_
