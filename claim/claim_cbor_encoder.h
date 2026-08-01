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

#ifndef THIRD_PARTY_CREDENTIO_CLAIM_CLAIM_CBOR_ENCODER_H_
#define THIRD_PARTY_CREDENTIO_CLAIM_CLAIM_CBOR_ENCODER_H_

#include <string>

#include "absl/status/statusor.h"
#include "proto/manifest.pb.h"

namespace credentio {

// An encoder to serialize a C2PA Claim as CBOR.
class ClaimCborEncoder {
 public:
  virtual ~ClaimCborEncoder() = default;

  virtual absl::StatusOr<std::string> ToCbor(const Claim& claim) const = 0;
};

// Returns a standard singleton ClaimCborEncoder.
const ClaimCborEncoder& GetClaimCborEncoder(bool skip_validity_checks_for_test);

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_CLAIM_CLAIM_CBOR_ENCODER_H_
