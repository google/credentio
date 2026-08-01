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

#ifndef THIRD_PARTY_CREDENTIO_TESTING_MOCK_ASSERTION_VALIDATOR_H_
#define THIRD_PARTY_CREDENTIO_TESTING_MOCK_ASSERTION_VALIDATOR_H_

#include <string>

#include "absl/container/flat_hash_set.h"
#include "assertion/validator.h"
#include "gmock/gmock.h"
#include "jumbf/uri.h"
#include "validator/tracker.h"

namespace credentio {

class MockAssertionValidator : public AssertionValidator {
 public:
  MOCK_METHOD(void, ValidateClaimAssertions,
              (const jumbf::UriResolver& uri_resolver,
               const absl::flat_hash_set<std::string>& redacted_assertion_paths,
               Manifest& manifest, ValidationTracker& validation_tracker),
              (const, override));
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_TESTING_MOCK_ASSERTION_VALIDATOR_H_
