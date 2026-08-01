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

#include "formats/tiff/assessor.h"

#include <cstdint>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "formats/tiff/constants.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/endian/endian_reading.h"

namespace credentio {

absl::StatusOr<bool> TiffAssessor::IsSupported(riegeli::Reader& input) const {
  int64_t starting_position = input.pos();

  uint32_t leading_bytes;
  if (!riegeli::ReadBigEndian<uint32_t>(input, leading_bytes)) {
    return input.StatusOrAnnotate(
        absl::DataLossError("kUnexpectedEof; header"));
  }
  if (!input.Seek(starting_position) || input.pos() != starting_position) {
    return input.StatusOrAnnotate(absl::DataLossError("kUnexpectedEof; seek"));
  }

  return leading_bytes == kTiffLittleEndianHeader ||
         leading_bytes == kTiffBigEndianHeader;
}

}  // namespace credentio
