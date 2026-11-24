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

#include "testing/ml_dsa_testing.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>

#include "absl/base/no_destructor.h"
#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "openssl/base.h"
#include "openssl/bio.h"
#include "openssl/evp.h"
#include "openssl/mldsa.h"
#include "openssl/pem.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_sign.h"
#include "tink/restricted_data.h"
#include "tink/signature/config_v0.h"
#include "tink/signature/ml_dsa_parameters.h"
#include "tink/signature/ml_dsa_private_key.h"
#include "tink/signature/signature_config.h"

namespace credentio {
namespace {

using ::crypto::tink::GetPartialKeyAccess;
using ::crypto::tink::InsecureSecretKeyAccess;
using ::crypto::tink::KeysetHandle;
using ::crypto::tink::KeysetHandleBuilder;
using ::crypto::tink::KeyStatus;
using ::crypto::tink::MlDsaParameters;
using ::crypto::tink::MlDsaPrivateKey;
using ::crypto::tink::PublicKeySign;
using ::crypto::tink::RestrictedData;
using ::crypto::tink::SignatureConfig;

absl::StatusOr<int> ExpectedEvpPkeyId(MlDsaParameters::Instance instance) {
  switch (instance) {
    case MlDsaParameters::Instance::kMlDsa44:
      return EVP_PKEY_ML_DSA_44;
    case MlDsaParameters::Instance::kMlDsa65:
      return EVP_PKEY_ML_DSA_65;
    case MlDsaParameters::Instance::kMlDsa87:
      return EVP_PKEY_ML_DSA_87;
    default:
      return absl::InvalidArgumentError("Unsupported ML-DSA instance.");
  }
}

}  // namespace

bssl::UniquePtr<EVP_PKEY> CreateTestMlDsaKey(const EVP_PKEY_ALG* alg) {
  ABSL_CHECK_NE(alg, nullptr);
  bssl::UniquePtr<EVP_PKEY> pkey(EVP_PKEY_generate_from_alg(alg));
  ABSL_CHECK_NE(pkey, nullptr);
  return pkey;
}

absl::StatusOr<MlDsaPrivateKey> LoadTestMlDsaKeyFromPem(
    absl::string_view pem, const MlDsaParameters& params) {
  bssl::UniquePtr<BIO> bio(BIO_new_mem_buf(pem.data(), pem.size()));
  if (bio == nullptr) {
    return absl::InternalError("Failed to create BIO.");
  }
  bssl::UniquePtr<EVP_PKEY> pkey(
      PEM_read_bio_PrivateKey(bio.get(), /*out=*/nullptr, /*cb=*/nullptr,
                              /*userdata=*/nullptr));
  if (pkey == nullptr) {
    return absl::InvalidArgumentError(
        "Failed to parse PEM-encoded private key.");
  }

  ABSL_ASSIGN_OR_RETURN(int expected_id,
                        ExpectedEvpPkeyId(params.GetInstance()));
  if (EVP_PKEY_id(pkey.get()) != expected_id) {
    return absl::InvalidArgumentError(
        absl::StrCat("ML-DSA key type mismatch: got EVP_PKEY_id ",
                     EVP_PKEY_id(pkey.get()), ", expected ", expected_id));
  }

  uint8_t seed[MLDSA_SEED_BYTES];
  size_t seed_len = sizeof(seed);
  if (!EVP_PKEY_get_private_seed(pkey.get(), seed, &seed_len) ||
      seed_len != MLDSA_SEED_BYTES) {
    return absl::InvalidArgumentError("Failed to extract ML-DSA private seed.");
  }

  RestrictedData restricted_seed(
      absl::string_view(reinterpret_cast<const char*>(seed), seed_len),
      InsecureSecretKeyAccess::Get());
  return MlDsaPrivateKey::Create(params, restricted_seed,
                                 /*id_requirement=*/std::nullopt,
                                 GetPartialKeyAccess());
}

absl::StatusOr<std::unique_ptr<PublicKeySign>> CreateTestMlDsaSigner(
    const MlDsaPrivateKey& private_key) {
  static const absl::NoDestructor<absl::Status> registration_status(
      SignatureConfig::Register());
  ABSL_RETURN_IF_ERROR(*registration_status);

  ABSL_ASSIGN_OR_RETURN(
      KeysetHandle handle,
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              private_key, KeyStatus::kEnabled, /*is_primary=*/true))
          .Build());
  return handle.GetPrimitive<PublicKeySign>(crypto::tink::ConfigSignatureV0());
}

absl::StatusOr<std::unique_ptr<PublicKeySign>> CreateTestMlDsaSignerFromPem(
    absl::string_view pem, const MlDsaParameters& params) {
  ABSL_ASSIGN_OR_RETURN(MlDsaPrivateKey private_key,
                        LoadTestMlDsaKeyFromPem(pem, params));
  return CreateTestMlDsaSigner(private_key);
}

}  // namespace credentio
