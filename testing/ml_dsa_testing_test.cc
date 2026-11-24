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

#include <memory>
#include <string>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "openssl/base.h"
#include "openssl/bio.h"
#include "openssl/evp.h"
#include "openssl/mldsa.h"
#include "openssl/nid.h"
#include "openssl/pem.h"
#include "testing/crypto_testing.h"
#include "tink/public_key_sign.h"
#include "tink/signature/ml_dsa_parameters.h"

namespace credentio {
namespace {

using ::absl_testing::StatusIs;
using ::crypto::tink::MlDsaParameters;
using ::crypto::tink::PublicKeySign;
using ::testing::HasSubstr;
using ::testing::NotNull;
using ::testing::SizeIs;

TEST(MlDsaTestingTest, CreateTestMlDsaKeyAndSign44) {
  bssl::UniquePtr<EVP_PKEY> key = CreateTestMlDsaKey(EVP_pkey_ml_dsa_44());
  ASSERT_THAT(key, NotNull());
  EXPECT_EQ(EVP_PKEY_id(key.get()), EVP_PKEY_ML_DSA_44);

  absl::StatusOr<MlDsaParameters> params = MlDsaParameters::Create(
      MlDsaParameters::Instance::kMlDsa44, MlDsaParameters::Variant::kNoPrefix);
  ABSL_ASSERT_OK(params);

  std::string pem = KeyToPem(key.get());
  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      CreateTestMlDsaSignerFromPem(pem, *params);
  ABSL_ASSERT_OK(signer);

  absl::StatusOr<std::string> signature = (*signer)->Sign("test message");
  ABSL_ASSERT_OK(signature);
  EXPECT_THAT(*signature, SizeIs(MLDSA44_SIGNATURE_BYTES));
}

TEST(MlDsaTestingTest, CreateTestMlDsaKeyAndSign65) {
  bssl::UniquePtr<EVP_PKEY> key = CreateTestMlDsaKey(EVP_pkey_ml_dsa_65());
  ASSERT_THAT(key, NotNull());
  EXPECT_EQ(EVP_PKEY_id(key.get()), EVP_PKEY_ML_DSA_65);

  absl::StatusOr<MlDsaParameters> params = MlDsaParameters::Create(
      MlDsaParameters::Instance::kMlDsa65, MlDsaParameters::Variant::kNoPrefix);
  ABSL_ASSERT_OK(params);

  std::string pem = KeyToPem(key.get());
  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      CreateTestMlDsaSignerFromPem(pem, *params);
  ABSL_ASSERT_OK(signer);

  absl::StatusOr<std::string> signature = (*signer)->Sign("test message");
  ABSL_ASSERT_OK(signature);
  EXPECT_THAT(*signature, SizeIs(MLDSA65_SIGNATURE_BYTES));
}

TEST(MlDsaTestingTest, CreateTestMlDsaKeyAndSign87) {
  bssl::UniquePtr<EVP_PKEY> key = CreateTestMlDsaKey(EVP_pkey_ml_dsa_87());
  ASSERT_THAT(key, NotNull());
  EXPECT_EQ(EVP_PKEY_id(key.get()), EVP_PKEY_ML_DSA_87);

  absl::StatusOr<MlDsaParameters> params = MlDsaParameters::Create(
      MlDsaParameters::Instance::kMlDsa87, MlDsaParameters::Variant::kNoPrefix);
  ABSL_ASSERT_OK(params);

  std::string pem = KeyToPem(key.get());
  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      CreateTestMlDsaSignerFromPem(pem, *params);
  ABSL_ASSERT_OK(signer);

  absl::StatusOr<std::string> signature = (*signer)->Sign("test message");
  ABSL_ASSERT_OK(signature);
  EXPECT_THAT(*signature, SizeIs(MLDSA87_SIGNATURE_BYTES));
}

TEST(MlDsaTestingTest, LoadTestMlDsaKeyFromPemFailsOnInvalidPem) {
  absl::StatusOr<MlDsaParameters> params = MlDsaParameters::Create(
      MlDsaParameters::Instance::kMlDsa44, MlDsaParameters::Variant::kNoPrefix);
  ABSL_ASSERT_OK(params);

  EXPECT_THAT(LoadTestMlDsaKeyFromPem("not a valid pem", *params),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("Failed to parse PEM-encoded private key")));
}

TEST(MlDsaTestingTest, LoadTestMlDsaKeyFromPemFailsOnPublicKeyPem) {
  bssl::UniquePtr<EVP_PKEY> key = CreateTestMlDsaKey(EVP_pkey_ml_dsa_44());
  bssl::UniquePtr<BIO> bio(BIO_new(BIO_s_mem()));
  ASSERT_TRUE(PEM_write_bio_PUBKEY(bio.get(), key.get()));
  const uint8_t* data = nullptr;
  size_t len = 0;
  ASSERT_TRUE(BIO_mem_contents(bio.get(), &data, &len));
  std::string pub_pem(reinterpret_cast<const char*>(data), len);

  absl::StatusOr<MlDsaParameters> params = MlDsaParameters::Create(
      MlDsaParameters::Instance::kMlDsa44, MlDsaParameters::Variant::kNoPrefix);
  ABSL_ASSERT_OK(params);

  EXPECT_THAT(LoadTestMlDsaKeyFromPem(pub_pem, *params),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("Failed to parse PEM-encoded private key")));
}

TEST(MlDsaTestingTest, LoadTestMlDsaKeyFromPemFailsOnWrongAlgorithm) {
  bssl::UniquePtr<EVP_PKEY> ec_key = CreateTestEcKey(NID_X9_62_prime256v1);
  std::string pem = KeyToPem(ec_key.get());

  absl::StatusOr<MlDsaParameters> params = MlDsaParameters::Create(
      MlDsaParameters::Instance::kMlDsa44, MlDsaParameters::Variant::kNoPrefix);
  ABSL_ASSERT_OK(params);

  EXPECT_THAT(LoadTestMlDsaKeyFromPem(pem, *params),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("ML-DSA key type mismatch")));
}

TEST(MlDsaTestingTest, LoadTestMlDsaKeyFromPemFailsOnMismatchedMlDsaInstance) {
  bssl::UniquePtr<EVP_PKEY> key44 = CreateTestMlDsaKey(EVP_pkey_ml_dsa_44());
  std::string pem44 = KeyToPem(key44.get());

  absl::StatusOr<MlDsaParameters> params65 = MlDsaParameters::Create(
      MlDsaParameters::Instance::kMlDsa65, MlDsaParameters::Variant::kNoPrefix);
  ABSL_ASSERT_OK(params65);

  EXPECT_THAT(LoadTestMlDsaKeyFromPem(pem44, *params65),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("ML-DSA key type mismatch")));
}

}  // namespace
}  // namespace credentio
