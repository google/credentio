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

#ifndef THIRD_PARTY_CREDENTIO_FORMATS_ASSET_BOX_H_
#define THIRD_PARTY_CREDENTIO_FORMATS_ASSET_BOX_H_

#include <ostream>
#include <string>

#include "formats/byte_range.h"

namespace credentio {

// The box and its location in the asset.
struct AssetBox {
  std::string identifier;
  ByteRange byte_range;

  bool operator==(const AssetBox& other) const {
    return identifier == other.identifier && byte_range == other.byte_range;
  }
  bool operator!=(const AssetBox& other) const { return !(*this == other); }
};

inline std::ostream& operator<<(std::ostream& os, const AssetBox& box) {
  return os << "AssetBox{identifier: " << box.identifier << ", byte_range: {"
            << box.byte_range.offset << ", " << box.byte_range.length << "}}";
}

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_FORMATS_ASSET_BOX_H_
