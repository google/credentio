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

#ifndef THIRD_PARTY_CREDENTIO_GENERATOR_MANIFEST_STORE_TRANSFORMER_H_
#define THIRD_PARTY_CREDENTIO_GENERATOR_MANIFEST_STORE_TRANSFORMER_H_

#include "absl/status/status.h"
#include "jumbf/box_builder.h"

namespace credentio {

// Interface for transforming manifest store JUMBF BuiltSuperBox structures
// before final output.
class ManifestStoreTransformer {
 public:
  virtual ~ManifestStoreTransformer() = default;
  virtual absl::Status Transform(jumbf::BuiltSuperBox* box) const = 0;
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_GENERATOR_MANIFEST_STORE_TRANSFORMER_H_
