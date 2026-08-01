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

#ifndef THIRD_PARTY_CREDENTIO_TESTING_MOCK_COSE_VERIFIER_H_
#define THIRD_PARTY_CREDENTIO_TESTING_MOCK_COSE_VERIFIER_H_

#include <optional>

#include "absl/strings/string_view.h"
#include "cose/verifier.h"
#include "gmock/gmock.h"
#include "proto/cose_verification_result.pb.h"

namespace credentio {

class MockCoseVerifier : public CoseVerifier {
 public:
  MOCK_METHOD(CoseVerificationResult, Verify,
              (absl::string_view signature, absl::string_view data),
              (const, override));
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_TESTING_MOCK_COSE_VERIFIER_H_
