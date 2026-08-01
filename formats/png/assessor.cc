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

#include "formats/png/assessor.h"

#include <cstdint>
#include <string>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "formats/png/constants.h"
#include "riegeli/bytes/reader.h"

namespace credentio {

absl::StatusOr<bool> PngAssessor::IsSupported(riegeli::Reader& input) const {
  int64_t starting_position = input.pos();

  std::string header;
  if (!input.Read(kPngHeader.size(), header)) {
    return input.StatusOrAnnotate(
        absl::DataLossError("kUnexpectedEof; header"));
  }
  if (!input.Seek(starting_position) || input.pos() != starting_position) {
    return input.StatusOrAnnotate(absl::DataLossError("kUnexpectedEof; seek"));
  }

  return header == kPngHeader;
}

}  // namespace credentio
