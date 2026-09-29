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

#ifndef THIRD_PARTY_CREDENTIO_TESTING_NONPROD_VALIDATOR_H_
#define THIRD_PARTY_CREDENTIO_TESTING_NONPROD_VALIDATOR_H_

#include <cstdint>
#include <memory>

#include "absl/status/statusor.h"
#include "absl/time/clock_interface.h"
#include "validator/asset_validator.h"

namespace credentio {

struct NonProdValidatorOptions {
  // See ValidatorOptions::max_chunk_bytes in
  // credentio/validator/validator_options.h.
  int64_t max_chunk_bytes = 1048576;  // 1 MiB

  // Clock to use for checking certificate validity.
  // Should only be overridden for testing.
  absl::Clock* clock = &absl::Clock::GetRealClock();
};

// Creates a new `AssetValidator` instance with the given `options`, trusting
// certificates issued by `DefaultTestPki()`.
//
// Output of this implementation *must not be considered trustworthy*.
absl::StatusOr<std::unique_ptr<AssetValidator>> CreateNonProdValidator(
    const NonProdValidatorOptions& options = {});

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_TESTING_NONPROD_VALIDATOR_H_
