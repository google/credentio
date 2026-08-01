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

#ifndef THIRD_PARTY_CREDENTIO_BINDINGS_BMFF_EXCLUSION_CHECKER_H_
#define THIRD_PARTY_CREDENTIO_BINDINGS_BMFF_EXCLUSION_CHECKER_H_

#include "proto/bmff_based_hash_assertion.pb.h"

namespace credentio {

// Returns true if the given assertion contains any additional exclusions
// beyond the required or allowed exclusions.
// See:
// https://spec.c2pa.org/specifications/specifications/2.4/specs/C2PA_Specification.html#_exclusion_list_requirements
bool HasAdditionalExclusions(const BmffBasedHashAssertion& assertion);

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_BINDINGS_BMFF_EXCLUSION_CHECKER_H_
