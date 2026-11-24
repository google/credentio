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

// Utilities for testing ML-DSA keys and signatures.
#ifndef THIRD_PARTY_CREDENTIO_TESTING_ML_DSA_TESTING_H_
#define THIRD_PARTY_CREDENTIO_TESTING_ML_DSA_TESTING_H_

#include <memory>

#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "openssl/base.h"
#include "openssl/evp.h"
#include "tink/public_key_sign.h"
#include "tink/signature/ml_dsa_parameters.h"
#include "tink/signature/ml_dsa_private_key.h"

namespace credentio {

// Generates a test ML-DSA key pair for `alg` (`EVP_pkey_ml_dsa_44()`,
// `EVP_pkey_ml_dsa_65()`, or `EVP_pkey_ml_dsa_87()`). CHECK-fails on error.
bssl::UniquePtr<EVP_PKEY> CreateTestMlDsaKey(const EVP_PKEY_ALG* alg);

// Loads an ML-DSA private key from an unencrypted PKCS#8 PEM string using the
// seed representation defined in RFC 9881 Section 6.
absl::StatusOr<crypto::tink::MlDsaPrivateKey> LoadTestMlDsaKeyFromPem(
    absl::string_view pem, const crypto::tink::MlDsaParameters& params);

// Creates a Tink `PublicKeySign` primitive for `private_key`.
absl::StatusOr<std::unique_ptr<crypto::tink::PublicKeySign>>
CreateTestMlDsaSigner(const crypto::tink::MlDsaPrivateKey& private_key);

// Loads an ML-DSA private key from an unencrypted PKCS#8 PEM string and
// returns a Tink `PublicKeySign` primitive for it.
absl::StatusOr<std::unique_ptr<crypto::tink::PublicKeySign>>
CreateTestMlDsaSignerFromPem(absl::string_view pem,
                             const crypto::tink::MlDsaParameters& params);

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_TESTING_ML_DSA_TESTING_H_
