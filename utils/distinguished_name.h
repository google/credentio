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

#ifndef THIRD_PARTY_CREDENTIO_UTILS_DISTINGUISHED_NAME_H_
#define THIRD_PARTY_CREDENTIO_UTILS_DISTINGUISHED_NAME_H_

#include <string>

#include "absl/container/flat_hash_map.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"

namespace credentio {

// Parses an RFC 2253 DN value (e.g., "CN=SnazzyCamera 2.0,OU=Snazzy
// Cams,O=SnazzyCo\, LLC,L=Somewhere,ST=MD,C=US").
absl::StatusOr<absl::flat_hash_map<std::string, std::string>>
ParseDistinguishedName(absl::string_view distinguished_name);

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_UTILS_DISTINGUISHED_NAME_H_
