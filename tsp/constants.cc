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

#include "tsp/constants.h"

#include "absl/log/die_if_null.h"
#include "openssl/base.h"
#include "openssl/obj.h"

namespace credentio {

const ASN1_OBJECT* IdAaSigningCertificateV2() {
  static const ASN1_OBJECT* singleton = ABSL_DIE_IF_NULL(
      OBJ_txt2obj("1.2.840.113549.1.9.16.2.47", /*dont_search_names=*/true));
  return singleton;
}

}  // namespace credentio
