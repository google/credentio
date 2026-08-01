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

#ifndef THIRD_PARTY_CREDENTIO_TSP_CONSTANTS_H_
#define THIRD_PARTY_CREDENTIO_TSP_CONSTANTS_H_

#include "absl/strings/string_view.h"
#include "openssl/base.h"

namespace credentio {
// Format string for GenTime values. Compatible with `absl::FormatTime` and
// `absl::ParseTime`.
constexpr inline absl::string_view kGenTimeFormat = "%E4Y%m%d%H%M%E*SZ";

// The OID `id-aa-signingCertificateV2` as defined by RFC 5035.
const ASN1_OBJECT* IdAaSigningCertificateV2();

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_TSP_CONSTANTS_H_
