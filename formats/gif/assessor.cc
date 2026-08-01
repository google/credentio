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

#include "formats/gif/assessor.h"

#include <cstdint>
#include <string>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "formats/gif/constants.h"
#include "riegeli/bytes/reader.h"

namespace credentio {

absl::StatusOr<bool> GifAssessor::IsSupported(riegeli::Reader& input) const {
  if (input.Size() < kMinGifSize) {
    return false;
  }

  int64_t starting_position = input.pos();

  std::string payload;
  if (!input.Read(kGifHeaderBlock.size(), payload)) {
    return input.StatusOrAnnotate(
        absl::InternalError("Failed to read GIF header block"));
  }
  if (!input.Seek(starting_position) || input.pos() != starting_position) {
    return input.StatusOrAnnotate(
        absl::InternalError("Failed to seek to starting position"));
  }

  return payload == kGifHeaderBlock;
}

}  // namespace credentio
