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

#ifndef THIRD_PARTY_CREDENTIO_FORMATS_JPEG_TESTING_JPEG_CREATOR_H_
#define THIRD_PARTY_CREDENTIO_FORMATS_JPEG_TESTING_JPEG_CREATOR_H_

#include <cstdint>
#include <string>
#include <vector>

namespace credentio {

struct JpegParams {
  uint16_t start_marker = 0xffd8;
  uint16_t end_markers = 0xffd9;

  std::vector<std::string> payload;
};

std::string CreateJpeg(const JpegParams& params);

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_FORMATS_JPEG_TESTING_JPEG_CREATOR_H_
