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

#include "cose/verifier.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/log/absl_check.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/escaping.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/substitute.h"
#include "absl/time/simulated_clock.h"
#include "absl/time/time.h"
#include "constants/spec_version.h"
#include "constants/status_codes.h"
#include "cose/sig_structure.h"
#include "cppbor/cppbor.h"
#include "crypto/algorithms.h"
#include "crypto/crypto_read_handler.h"
#include "crypto/default/default_crypto_read_handler.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "openssl/base.h"
#include "openssl/nid.h"
#include "proto/signature_info.pb.h"
#include "testing/cbor_utils.h"
#include "testing/crypto_testing.h"
#include "testing/proto_test_utils.h"
#include "testing/test_file_utils.h"
#include "testing/test_validation_tracker.h"

namespace credentio {
namespace {

using ::cbor::FromJson;
using ::credentio_testing::EqualsProto;
using ::testing::Contains;
using ::testing::Eq;
using ::testing::Gt;
using ::testing::IsEmpty;
using ::testing::Optional;
using ::testing::SizeIs;
using ::testing::TestWithParam;
using ::testing::ValuesIn;

std::optional<SignatureInfo> VerifyAndTrack(const CoseVerifier& verifier,
                                            absl::string_view signature,
                                            absl::string_view data,
                                            TestValidationTracker& t) {
  auto result = verifier.Verify(signature, data);
  t.tracker().MergeStatuses(result.validation_status());
  return result.has_signature_info()
             ? std::make_optional(result.signature_info())
             : std::nullopt;
}

// Creates a CryptoReadHandler for use in tests.
// If `legacy_claim_signer_trust_anchor_pem` is empty, trust checks for the
// claim signer will be skipped. Trust checks for the TSA are always skipped.
std::unique_ptr<CryptoReadHandler> CreateTestCryptoReadHandler(
    absl::string_view legacy_claim_signer_trust_anchor_pem = "") {
  absl::StatusOr<std::unique_ptr<CryptoReadHandler>> handler =
      CreateDefaultCryptoReadHandler({
          .legacy_claim_signer_trust_anchors_pem =
              legacy_claim_signer_trust_anchor_pem,
          .skip_claim_signer_trust_checks_for_test =
              legacy_claim_signer_trust_anchor_pem.empty(),
          .skip_tsa_trust_checks_for_test = true,
      });
  ABSL_CHECK_OK(handler.status());
  return *std::move(handler);
}

std::string LoadTestFile(absl::string_view filename) {
  absl::StatusOr<std::string> contents =
      credentio_testing::GetContents(filename);
  ABSL_CHECK_OK(contents.status());
  return *std::move(contents);
}

// c2patool trust anchor PEM file
constexpr absl::string_view kTrustAnchors =
    "credentio/testing/testdata/keys/trust_anchors.pem";

// https://www.iana.org/assignments/cose/cose.xhtml#algorithms
constexpr int64_t kCoseAlgPs256 = -37;
constexpr int64_t kCoseAlgEs256 = -7;
constexpr int64_t kCoseAlgA128Ctr = -65534;  // Unsupported by C2PA.
constexpr uint64_t kCoseAlgKey = 1;

// CBOR map keys for the `x5chain` header from RFC 9360.
constexpr int64_t kX5ChainKey = 33;
constexpr absl::string_view kX5ChainLegacyTextKey = "x5chain";

// Test inputs for a COSE message.
struct TestInputs {
  int64_t cose_alg;
  absl::string_view data_b64;
  absl::string_view signature_b64;
  std::vector<absl::string_view> certs_b64;
  absl::string_view protected_headers_b64;
  absl::string_view timestamp_cms_b64;
  std::optional<absl::Time> validation_time;
};

// Test inputs with an ECDSA (Es256) signature, captured from the c2patool
// test asset c2patool_003_with_ingredients.jpg.
const TestInputs& EcdsaInputs() {
  static const TestInputs* const kInputs = new TestInputs{
      .cose_alg = kCoseAlgEs256,
      .data_b64 =
          R"(qGhkYzp0aXRsZXZjMnBhdG9vbF8wMDNfYXNzZXQuanBnaWRjOmZvcm1hdGppbWFnZS9qcGVnamluc3RhbmNlSUR4LHhtcDppaWQ6NTQ2NDk3YzAtMDc1OC00YjljLTk5ZWQtMGMyMWMwM2Y4OWU3b2NsYWltX2dlbmVyYXRvcngdYzJwYXRvb2wvMC45LjUgYzJwYS1ycy8wLjMyLjd0Y2xhaW1fZ2VuZXJhdG9yX2luZm/2aXNpZ25hdHVyZXgZc2VsZiNqdW1iZj1jMnBhLnNpZ25hdHVyZWphc3NlcnRpb25zhKJjdXJseDRzZWxmI2p1bWJmPWMycGEuYXNzZXJ0aW9ucy9jMnBhLnRodW1ibmFpbC5jbGFpbS5qcGVnZGhhc2hYIG1gEts3XHQLsypf81+lktIB/nRS3Z+mpAy/ub6HzKdZomN1cmx4KnNlbGYjanVtYmY9YzJwYS5hc3NlcnRpb25zL2MycGEuaW5ncmVkaWVudGRoYXNoWCAmkJ3cgvgNA8ewe8nHVWgenMjvFIVW1gmKP5h13lbL1qJjdXJseEBzZWxmI2p1bWJmPWMycGEuYXNzZXJ0aW9ucy9jb20uZ29vZ2xlLmV4cGVyaW1lbnRhbC50ZXN0YXNzZXJ0aW9uZGhhc2hYID/yUOYnhnLRe3WbqJOn5ZYbxB3gAuY8ht1+8pAdG2oTomN1cmx4KXNlbGYjanVtYmY9YzJwYS5hc3NlcnRpb25zL2MycGEuaGFzaC5kYXRhZGhhc2hYIFbd4PhXiI/3Pthn9Fgk34giDmrCh0qeicwAabpryasAY2FsZ2ZzaGEyNTY=)",
      .signature_b64 =
          R"(3mcwe5jfLLxmy6V7BLaUP2bX9CPDZ2R1fEhVPSeVxsAlrqFIWVok4fKY7E7NDbOq0I7QjJGW2Lxzm6ioAWhulw==)",
      .certs_b64 =
          {
              // start time: 2022-06-10T11:46:40-07:00
              // end time:   2030-08-26T11:46:40-07:00
              R"(MIIChzCCAi6gAwIBAgIUcCTmJHYF8dZfG0d1UdT6/LXtkeYwCgYIKoZIzj0EAwIwgYwxCzAJBgNVBAYTAlVTMQswCQYDVQQIDAJDQTESMBAGA1UEBwwJU29tZXdoZXJlMScwJQYDVQQKDB5DMlBBIFRlc3QgSW50ZXJtZWRpYXRlIFJvb3QgQ0ExGTAXBgNVBAsMEEZPUiBURVNUSU5HX09OTFkxGDAWBgNVBAMMD0ludGVybWVkaWF0ZSBDQTAeFw0yMjA2MTAxODQ2NDBaFw0zMDA4MjYxODQ2NDBaMIGAMQswCQYDVQQGEwJVUzELMAkGA1UECAwCQ0ExEjAQBgNVBAcMCVNvbWV3aGVyZTEfMB0GA1UECgwWQzJQQSBUZXN0IFNpZ25pbmcgQ2VydDEZMBcGA1UECwwQRk9SIFRFU1RJTkdfT05MWTEUMBIGA1UEAwwLQzJQQSBTaWduZXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQPaL6RkAkYkKU4+IryBSYxJM3h77sFiMrbvbI8fG7w2Bbl9otNG/cch3DAw5rGAPV7NWkyl3QGuV/wt0MrAPDoo3gwdjAMBgNVHRMBAf8EAjAAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMEMA4GA1UdDwEB/wQEAwIGwDAdBgNVHQ4EFgQUFznP0y83joiNOCedQkxTtAMyNcowHwYDVR0jBBgwFoAUDnyNcma/osnlAJTvtW6A4rYOL2swCgYIKoZIzj0EAwIDRwAwRAIgOY/2szXjslg/MyJFZ2y7OH8giPYTsvS7UPRP9GI9NgICIDQPMKrELQUJEtipZ0TqvI/4mieoyRCeIiQtyuS0LACz)",

              // start time: 2022-06-10T11:46:40-07:00
              // end time:   2030-08-27T11:46:40-07:00
              R"(MIICajCCAg+gAwIBAgIUfXDXHH+6GtA2QEBX2IvJ2YnGMnUwCgYIKoZIzj0EAwIwdzELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAkNBMRIwEAYDVQQHDAlTb21ld2hlcmUxGjAYBgNVBAoMEUMyUEEgVGVzdCBSb290IENBMRkwFwYDVQQLDBBGT1IgVEVTVElOR19PTkxZMRAwDgYDVQQDDAdSb290IENBMB4XDTIyMDYxMDE4NDY0MFoXDTMwMDgyNzE4NDY0MFowgYwxCzAJBgNVBAYTAlVTMQswCQYDVQQIDAJDQTESMBAGA1UEBwwJU29tZXdoZXJlMScwJQYDVQQKDB5DMlBBIFRlc3QgSW50ZXJtZWRpYXRlIFJvb3QgQ0ExGTAXBgNVBAsMEEZPUiBURVNUSU5HX09OTFkxGDAWBgNVBAMMD0ludGVybWVkaWF0ZSBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHllI4O7a0EkpTYAWfPMD6Rnfk9iqhEmCQKMOR6J47Rvh2GGjUw4CS+aLT89ySukPTnzGsMQ4jK9d3V4Aq4QLsOjYzBhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMB0GA1UdDgQWBBQOfI1yZr+iyeUAlO+1boDitg4vazAfBgNVHSMEGDAWgBRembiG4Xgb2VcVWnUAUrYpDsuojDAKBggqhkjOPQQDAgNJADBGAiEAtdZ3+05CzFo90fWeZ4woeJcNQC4B84Ill3YeZVvR8ZECIQDVRdha1xEDKuNTAManY0zthSosfXcvLnZui1A/y/DYeg==)",
          },
      .protected_headers_b64 =
          R"(ogEmGCGCWQKLMIIChzCCAi6gAwIBAgIUcCTmJHYF8dZfG0d1UdT6/LXtkeYwCgYIKoZIzj0EAwIwgYwxCzAJBgNVBAYTAlVTMQswCQYDVQQIDAJDQTESMBAGA1UEBwwJU29tZXdoZXJlMScwJQYDVQQKDB5DMlBBIFRlc3QgSW50ZXJtZWRpYXRlIFJvb3QgQ0ExGTAXBgNVBAsMEEZPUiBURVNUSU5HX09OTFkxGDAWBgNVBAMMD0ludGVybWVkaWF0ZSBDQTAeFw0yMjA2MTAxODQ2NDBaFw0zMDA4MjYxODQ2NDBaMIGAMQswCQYDVQQGEwJVUzELMAkGA1UECAwCQ0ExEjAQBgNVBAcMCVNvbWV3aGVyZTEfMB0GA1UECgwWQzJQQSBUZXN0IFNpZ25pbmcgQ2VydDEZMBcGA1UECwwQRk9SIFRFU1RJTkdfT05MWTEUMBIGA1UEAwwLQzJQQSBTaWduZXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQPaL6RkAkYkKU4+IryBSYxJM3h77sFiMrbvbI8fG7w2Bbl9otNG/cch3DAw5rGAPV7NWkyl3QGuV/wt0MrAPDoo3gwdjAMBgNVHRMBAf8EAjAAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMEMA4GA1UdDwEB/wQEAwIGwDAdBgNVHQ4EFgQUFznP0y83joiNOCedQkxTtAMyNcowHwYDVR0jBBgwFoAUDnyNcma/osnlAJTvtW6A4rYOL2swCgYIKoZIzj0EAwIDRwAwRAIgOY/2szXjslg/MyJFZ2y7OH8giPYTsvS7UPRP9GI9NgICIDQPMKrELQUJEtipZ0TqvI/4mieoyRCeIiQtyuS0LACzWQJuMIICajCCAg+gAwIBAgIUfXDXHH+6GtA2QEBX2IvJ2YnGMnUwCgYIKoZIzj0EAwIwdzELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAkNBMRIwEAYDVQQHDAlTb21ld2hlcmUxGjAYBgNVBAoMEUMyUEEgVGVzdCBSb290IENBMRkwFwYDVQQLDBBGT1IgVEVTVElOR19PTkxZMRAwDgYDVQQDDAdSb290IENBMB4XDTIyMDYxMDE4NDY0MFoXDTMwMDgyNzE4NDY0MFowgYwxCzAJBgNVBAYTAlVTMQswCQYDVQQIDAJDQTESMBAGA1UEBwwJU29tZXdoZXJlMScwJQYDVQQKDB5DMlBBIFRlc3QgSW50ZXJtZWRpYXRlIFJvb3QgQ0ExGTAXBgNVBAsMEEZPUiBURVNUSU5HX09OTFkxGDAWBgNVBAMMD0ludGVybWVkaWF0ZSBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHllI4O7a0EkpTYAWfPMD6Rnfk9iqhEmCQKMOR6J47Rvh2GGjUw4CS+aLT89ySukPTnzGsMQ4jK9d3V4Aq4QLsOjYzBhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMB0GA1UdDgQWBBQOfI1yZr+iyeUAlO+1boDitg4vazAfBgNVHSMEGDAWgBRembiG4Xgb2VcVWnUAUrYpDsuojDAKBggqhkjOPQQDAgNJADBGAiEAtdZ3+05CzFo90fWeZ4woeJcNQC4B84Ill3YeZVvR8ZECIQDVRdha1xEDKuNTAManY0zthSosfXcvLnZui1A/y/DYeg==)",
  };
  return *kInputs;
}

// Test inputs with an RSASSA-PSS (ps256) signature, captured from the Truepic
// test asset truepic_scotland_modified_original_photo_portrait_2.jpg.
const TestInputs& RsaInputs() {
  static const TestInputs* const kInputs = new TestInputs{
      .cose_alg = kCoseAlgPs256,
      .data_b64 =
          R"(qGhkYzp0aXRsZXg3dHJ1ZXBpY19zY290bGFuZF9tb2RpZmllZF9vcmlnaW5hbF9waG90b19wb3J0cmFpdF8yLmpwZ2lkYzpmb3JtYXRqaW1hZ2UvanBlZ2ppbnN0YW5jZUlEeCx4bXA6aWlkOmUyM2M3NTBmLTk4ZDgtNDJhYy05OTZhLWYzNmM1MDMwMjhmN29jbGFpbV9nZW5lcmF0b3J4NkFkb2JlIFBob3Rvc2hvcC8yNS45LjEgYWRvYmVfYzJwYS8wLjkuMyBjMnBhLXJzLzAuMzEuMHRjbGFpbV9nZW5lcmF0b3JfaW5mb4G/ZG5hbWVvQWRvYmUgUGhvdG9zaG9wZ3ZlcnNpb25mMjUuOS4xb2NvbS5hZG9iZS5idWlsZHgaMjAyNDA2MTAuci42MjYgZTNhYWUzNSBtYWP/aXNpZ25hdHVyZXgZc2VsZiNqdW1iZj1jMnBhLnNpZ25hdHVyZWphc3NlcnRpb25zhaJjdXJseDRzZWxmI2p1bWJmPWMycGEuYXNzZXJ0aW9ucy9jMnBhLnRodW1ibmFpbC5jbGFpbS5qcGVnZGhhc2hYIL6zk7O8lF9McG6FqZqZqYuvpmz5GKNHp1jzhk3JX+kBomN1cmx4KnNlbGYjanVtYmY9YzJwYS5hc3NlcnRpb25zL2MycGEuaW5ncmVkaWVudGRoYXNoWCAa6DPM1XQ0ptBXb/frXGHY86WqaIgx8Y2WgTBsMsovJKJjdXJseDdzZWxmI2p1bWJmPWMycGEuYXNzZXJ0aW9ucy9zdGRzLnNjaGVtYS1vcmcuQ3JlYXRpdmVXb3JrZGhhc2hYIN5hmP5wO29XQBJJI/y0hx5MYUHO80EaHLfRpVtxwr64omN1cmx4J3NlbGYjanVtYmY9YzJwYS5hc3NlcnRpb25zL2MycGEuYWN0aW9uc2RoYXNoWCCTDQkhtjaibgdQyqjS6p1/RrQsNmSped3fa2Wcf7KeLaJjdXJseClzZWxmI2p1bWJmPWMycGEuYXNzZXJ0aW9ucy9jMnBhLmhhc2guZGF0YWRoYXNoWCAophRoGCHt17NwNAhRiC+o0ArPZp3WwQrJmNNHj+JNmGNhbGdmc2hhMjU2)",
      .signature_b64 =
          R"(gKMY2GBrRX/XCd33eM8tROFPRMp89A+xy9n4XcIYQRIwhHrbI2wTZ+uiygOV7+RROmUulw4s5a+hZDejh4AiiGijeS2wwLF39psjAOhjYy9ZWIuVVeK5ijd4dnAwqRULzNgzvdYtCf6k67HLeIf2QNnhcRhEmP1kUEzK0lCLhnzPREcljIc2YRcRgP9hnHuYZ2GSDnblQqB+JeTXSER2sqSVl6FxNRf+vojy8oytp2mnn2CMPF2JOAQnJD/FwCVqD1257H9ogLKj9Z9ak1pNryyv8uqpgGOnxQ1xTz0diDE/JYSLVcSLhgWolRJgXu2VyB+UXewOFTIo81qpUM186w==)",
      .certs_b64 =
          {
              // start time: 2024-01-10T16:00:00-08:00
              // end time:   2025-01-10T15:59:59-08:00
              R"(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)",
              // start time: 2016-11-28T16:00:00-08:00
              // end time:   2041-11-28T15:59:59-08:00
              R"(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)",
          },
      .protected_headers_b64 =
          R"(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)",
  };
  return *kInputs;
}

MATCHER_P2(FailureStatusIs, code, explanation, "") {
  return arg.code() == absl::StrCat(code) &&
         absl::StrContains(arg.explanation(), explanation);
}

std::string Base64Escape(std::vector<uint8_t> bytes) {
  return absl::Base64Escape(absl::string_view(
      reinterpret_cast<const char*>(bytes.data()), bytes.size()));
}

std::string Base64Unescape(absl::string_view base64) {
  std::string bytes;
  ABSL_CHECK(absl::Base64Unescape(base64, &bytes));
  return bytes;
}

TEST(CoseVerifierTest, SignatureIsNotCbor) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  EXPECT_FALSE(VerifyAndTrack(*verifier, "signature", "data", t));
  EXPECT_THAT(t.GetFailures(),
              ContainsFailure(FailureStatusCode::kSigningCredentialInvalid));
}

TEST(CoseVerifierTest, SignatureIsNotACborArray) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  auto signature = cbor::FromJson(R"json({"vendor": "Google"})json");
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(t.GetFailures(),
              ContainsFailure(FailureStatusCode::kSigningCredentialInvalid));
}

TEST(CoseVerifierTest, ArraySizeIsIncorrect) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  auto signature = cbor::FromJson(R"json(["a", "b", "c"])json");
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(t.GetFailures(),
              ContainsFailure(FailureStatusCode::kSigningCredentialInvalid));
}

TEST(CoseVerifierTest, InvalidProtectedHeaders) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  auto signature = cbor::FromJson(R"json([{"a": "b"}, "c", "d", "e"])json");
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(t.GetFailures(),
              ContainsFailure(FailureStatusCode::kSigningCredentialInvalid));
}

TEST(CoseVerifierTest, InvalidUnprotectedHeaders) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  auto signature = cbor::FromJson(R"json(["b64'YQ=='", "b", "c", "d"])json");
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(t.GetFailures(),
              ContainsFailure(FailureStatusCode::kSigningCredentialInvalid));
}

TEST(CoseVerifierTest, InvalidPayload) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  auto signature =
      cbor::FromJson(R"json(["b64'YQ=='", {"b": "c"}, {"d": "e"}, "f"])json");
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(t.GetFailures(),
              ContainsFailure(FailureStatusCode::kSigningCredentialInvalid));
}

TEST(CoseVerifierTest, InvalidPayloadBStr) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  auto signature =
      cbor::FromJson(R"json(["b64'YQ=='", {"b": "c"}, "b64'Yw=='", "f"])json");
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(t.GetFailures(),
              ContainsFailure(FailureStatusCode::kSigningCredentialInvalid));
}

TEST(CoseVerifierTest, InvalidSignature) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  auto signature =
      cbor::FromJson(R"json(["b64'YQ=='", {"b": "c"}, null, {"e": "f"}])json");
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(t.GetFailures(),
              ContainsFailure(FailureStatusCode::kSigningCredentialInvalid));
}

TEST(CoseVerifierTest, PayloadHeaderIsNotAMap) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  auto signature =
      cbor::FromJson(R"json(["b64'YQ=='", {"b": "c"}, null, "b64'Yw=='"])json");
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(t.GetFailures(),
              ContainsFailure(FailureStatusCode::kSigningCredentialInvalid));
}

TEST(CoseVerifierTest, PayloadHeaderWithoutCertificateChain) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  auto payload = cbor::FromJson(R"json({"foo": "bar"})json");
  auto payload_b64 = absl::Base64Escape(payload);
  auto signature = cbor::FromJson(absl::Substitute(
      R"json(["b64'$0'", {"b": "c"}, null, "b64'Yw=='"])json", payload_b64));
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(t.GetFailures(),
              ContainsFailure(FailureStatusCode::kSigningCredentialInvalid));
}

TEST(CoseVerifierTest, PayloadHeaderWithSingleCertificate) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler(),
       .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest});
  TestValidationTracker t;
  cppbor::Map protected_headers;
  std::string cert = Base64Unescape(EcdsaInputs().certs_b64[0]);
  protected_headers.add(cppbor::Uint(kX5ChainKey), cppbor::Bstr(cert));
  protected_headers.add(cppbor::Uint(kCoseAlgKey), cppbor::Nint(kCoseAlgPs256));
  auto signature = cbor::FromJson(
      absl::Substitute(R"json(["b64'$0'", {"b": "c"}, null, "b64'Yw=='"])json",
                       Base64Escape(protected_headers.encode())));
  EXPECT_THAT(
      VerifyAndTrack(*verifier, signature, "data", t),
      Optional(EqualsProto(R"pb(
        cert_serial_number: "7024e6247605f1d65f1b477551d4fafcb5ed91e6"
        issuer: "CN=C2PA Signer,OU=FOR TESTING_ONLY,O=C2PA Test Signing Cert,L=Somewhere,ST=CA,C=US"
        certificate_issuer: "CN=Intermediate CA,OU=FOR TESTING_ONLY,O=C2PA Test Intermediate Root CA,L=Somewhere,ST=CA,C=US"
      )pb")));
  EXPECT_THAT(t.GetFailureStatuses(), IsEmpty());
}

TEST(CoseVerifierTest, PayloadHeaderWithInvalidCertificate) {
  bssl::UniquePtr<EVP_PKEY> ca_private_key = CreateTestEcKey(NID_secp384r1);
  bssl::UniquePtr<EVP_PKEY> claim_signer_private_key =
      CreateTestRsaKey(1024);  // Too small.
  auto x509_cert = CreateTestCertificate({
      .subject_common_name = "C2PA Claim Signer",
      .issuer_common_name = "C2PA CA",
      .signing_key = ca_private_key.get(),
      .private_key = claim_signer_private_key.get(),
  });
  std::string cert_der = CertToDer(x509_cert.get());

  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler(),
       .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest});
  TestValidationTracker t;
  cppbor::Map protected_headers;
  protected_headers.add(cppbor::Uint(kX5ChainKey), cppbor::Bstr(cert_der));
  protected_headers.add(cppbor::Uint(kCoseAlgKey), cppbor::Nint(kCoseAlgPs256));
  auto signature = cbor::FromJson(
      absl::Substitute(R"json(["b64'$0'", {"b": "c"}, null, "b64'Yw=='"])json",
                       Base64Escape(protected_headers.encode())));
  EXPECT_EQ(VerifyAndTrack(*verifier, signature, "data", t), std::nullopt);
  EXPECT_THAT(t.GetFailureStatuses(),
              Contains(FailureStatusIs(
                  FailureStatusCode::kSigningCredentialInvalid,
                  "RSA modulus does not fulfill C2PA requirements")));
}

TEST(CoseVerifierTest, PayloadHeaderWithMultipleCertificates) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler(),
       .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest});
  cppbor::Array x5chain;
  ASSERT_THAT(EcdsaInputs().certs_b64, SizeIs(Gt(1)));
  for (const auto& base64_cert : EcdsaInputs().certs_b64) {
    x5chain.add(cppbor::Bstr(Base64Unescape(base64_cert)));
  }
  cppbor::Map protected_headers;
  protected_headers.add(cppbor::Uint(kX5ChainKey), std::move(x5chain));
  protected_headers.add(cppbor::Uint(kCoseAlgKey),
                        cppbor::Nint(EcdsaInputs().cose_alg));
  auto signature = cbor::FromJson(
      absl::Substitute(R"json(["b64'$0'", {"b": "c"}, null, "b64'Yw=='"])json",
                       Base64Escape(protected_headers.encode())));
  TestValidationTracker t;
  EXPECT_THAT(
      VerifyAndTrack(*verifier, signature, "data", t),
      Optional(EqualsProto(R"pb(
        cert_serial_number: "7024e6247605f1d65f1b477551d4fafcb5ed91e6"
        issuer: "CN=C2PA Signer,OU=FOR TESTING_ONLY,O=C2PA Test Signing Cert,L=Somewhere,ST=CA,C=US"
        certificate_issuer: "CN=Intermediate CA,OU=FOR TESTING_ONLY,O=C2PA Test Intermediate Root CA,L=Somewhere,ST=CA,C=US"
      )pb")));
  EXPECT_THAT(t.GetFailureStatuses(), IsEmpty());
}

TEST(CoseVerifierTest, PayloadHeaderWithEmptyCertificateChain) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler(),
       .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest});
  cppbor::Array empty_x5chain;
  cppbor::Map protected_headers;
  protected_headers.add(cppbor::Uint(kX5ChainKey), std::move(empty_x5chain));
  protected_headers.add(cppbor::Uint(kCoseAlgKey),
                        cppbor::Nint(EcdsaInputs().cose_alg));
  auto signature = cbor::FromJson(
      absl::Substitute(R"json(["b64'$0'", {"b": "c"}, null, "b64'Yw=='"])json",
                       Base64Escape(protected_headers.encode())));
  TestValidationTracker t;
  EXPECT_EQ(VerifyAndTrack(*verifier, signature, "data", t), std::nullopt);
  EXPECT_THAT(
      t.GetFailureStatuses(),
      Contains(FailureStatusIs(FailureStatusCode::kSigningCredentialInvalid,
                               "no claim signer certificates")));
}

TEST(CoseVerifierTest, PayloadHeaderWithLegacyX5ChainTextKey) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler(),
       .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest});
  cppbor::Map protected_headers;
  std::string cert = Base64Unescape(EcdsaInputs().certs_b64[0]);
  protected_headers.add(cppbor::Tstr(kX5ChainLegacyTextKey),
                        cppbor::Bstr(cert));
  protected_headers.add(cppbor::Uint(kCoseAlgKey), cppbor::Nint(kCoseAlgPs256));
  auto signature = cbor::FromJson(
      absl::Substitute(R"json(["b64'$0'", {"b": "c"}, null, "b64'Yw=='"])json",
                       Base64Escape(protected_headers.encode())));
  TestValidationTracker t;
  EXPECT_THAT(
      VerifyAndTrack(*verifier, signature, "data", t),
      Optional(EqualsProto(R"pb(
        cert_serial_number: "7024e6247605f1d65f1b477551d4fafcb5ed91e6"
        issuer: "CN=C2PA Signer,OU=FOR TESTING_ONLY,O=C2PA Test Signing Cert,L=Somewhere,ST=CA,C=US"
        certificate_issuer: "CN=Intermediate CA,OU=FOR TESTING_ONLY,O=C2PA Test Intermediate Root CA,L=Somewhere,ST=CA,C=US"
      )pb")));
  EXPECT_THAT(t.GetFailureStatuses(), IsEmpty());
}

TEST(CoseVerifierTest, PayloadHeaderWithBothX5ChainKeys) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler(),
       .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest});
  cppbor::Map protected_headers;
  std::string cert = Base64Unescape(EcdsaInputs().certs_b64[0]);
  // When both keys are present, the legacy key is ignored.
  protected_headers.add(cppbor::Tstr(kX5ChainLegacyTextKey),
                        cppbor::Bstr("ignored value"));
  protected_headers.add(cppbor::Uint(kX5ChainKey), cppbor::Bstr(cert));
  protected_headers.add(cppbor::Uint(kCoseAlgKey), cppbor::Nint(kCoseAlgPs256));
  auto signature = cbor::FromJson(
      absl::Substitute(R"json(["b64'$0'", {"b": "c"}, null, "b64'Yw=='"])json",
                       Base64Escape(protected_headers.encode())));
  TestValidationTracker t;
  EXPECT_THAT(
      VerifyAndTrack(*verifier, signature, "data", t),
      Optional(EqualsProto(R"pb(
        cert_serial_number: "7024e6247605f1d65f1b477551d4fafcb5ed91e6"
        issuer: "CN=C2PA Signer,OU=FOR TESTING_ONLY,O=C2PA Test Signing Cert,L=Somewhere,ST=CA,C=US"
        certificate_issuer: "CN=Intermediate CA,OU=FOR TESTING_ONLY,O=C2PA Test Intermediate Root CA,L=Somewhere,ST=CA,C=US"
      )pb")));
  EXPECT_THAT(t.GetFailureStatuses(), IsEmpty());
}

TEST(CoseVerifierTest, UnprotectedPayloadHeaderWithSingleCertificate) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler(),
       .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest});
  TestValidationTracker t;
  cppbor::Map protected_headers;
  protected_headers.add(cppbor::Uint(kCoseAlgKey), cppbor::Nint(kCoseAlgPs256));
  std::string signature = FromJson(absl::Substitute(
      R"json(["b64'$0'", {"x5chain": "b64'$1'"}, null, "b64'Yw=='"])json",
      Base64Escape(protected_headers.encode()), EcdsaInputs().certs_b64[0]));
  EXPECT_TRUE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(t.GetFailureStatuses(), IsEmpty());
}

TEST(CoseVerifierTest, BothProtectedAndUnprotectedHeadersHaveCertificateChain) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler(),
       .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest});
  TestValidationTracker t;
  absl::string_view cert_b64 = EcdsaInputs().certs_b64[0];
  cppbor::Map protected_headers;
  protected_headers.add(cppbor::Uint(kX5ChainKey),
                        cppbor::Array(cppbor::Bstr(Base64Unescape(cert_b64))));
  protected_headers.add(cppbor::Uint(kCoseAlgKey), cppbor::Nint(kCoseAlgPs256));
  auto signature = FromJson(absl::Substitute(
      R"json(["b64'$0'", {"x5chain": "b64'$1'"}, null, "b64'Yw=='"])json",
      Base64Escape(protected_headers.encode()), cert_b64));
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(
      t.GetFailureStatuses(),
      Contains(FailureStatusIs(FailureStatusCode::kSigningCredentialInvalid,
                               "Certificate chain is present in both "
                               "protected and unprotected headers")));
}

TEST(CoseVerifierTest, UnsupportedSigningAlgorithm) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler(),
       .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest});
  TestValidationTracker t;
  cppbor::Map protected_headers;
  protected_headers.add(
      cppbor::Uint(kX5ChainKey),
      cppbor::Array(cppbor::Bstr(Base64Unescape(EcdsaInputs().certs_b64[0]))));
  protected_headers.add(cppbor::Uint(kCoseAlgKey),
                        cppbor::Nint(kCoseAlgA128Ctr));
  auto signature = FromJson(
      absl::Substitute(R"json(["b64'$0'", {"b": "c"}, null, "b64'Yw=='"])json",
                       Base64Escape(protected_headers.encode())));
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(t.GetFailureStatuses(),
              Contains(FailureStatusIs(FailureStatusCode::kAlgorithmUnsupported,
                                       "unsupported COSE algorithm")));
}

TEST(CoseVerifierTest, MlDsaRequiresC2pa25) {
  std::string cert = Base64Unescape(EcdsaInputs().certs_b64[0]);
  for (SigningAlgorithm alg :
       {SigningAlgorithm::kMlDsa44, SigningAlgorithm::kMlDsa65,
        SigningAlgorithm::kMlDsa87}) {
    absl::StatusOr<std::string> protected_header =
        EncodeProtectedHeader({.alg = alg, .certificate_chain = {cert}});
    ABSL_ASSERT_OK(protected_header);
    std::string cose_signature = EncodeCoseSign1TaggedStructure({
        .protected_header = *protected_header,
        .signature = "sig",
    });

    for (SpecVersion unsupported_version :
         {SpecVersion::kUnspecified, SpecVersion::kC2pa_2_2,
          SpecVersion::kC2pa_2_4}) {
      std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier({
          .crypto_read_handler = CreateTestCryptoReadHandler(),
          .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest,
          .spec_version = unsupported_version,
      });
      TestValidationTracker t;
      EXPECT_EQ(VerifyAndTrack(*verifier, cose_signature, "data", t),
                std::nullopt);
      EXPECT_THAT(
          t.GetFailureStatuses(),
          Contains(FailureStatusIs(FailureStatusCode::kAlgorithmUnsupported,
                                   "requires C2PA spec version 2.5 or later")));
    }

    std::unique_ptr<CoseVerifier> verifier_2_5 = CreateCoseVerifier({
        .crypto_read_handler = CreateTestCryptoReadHandler(),
        .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest,
        .spec_version = SpecVersion::kC2pa_2_5_experimental,
    });
    TestValidationTracker t;
    EXPECT_NE(VerifyAndTrack(*verifier_2_5, cose_signature, "data", t),
              std::nullopt);
    EXPECT_THAT(t.GetFailureStatuses(), IsEmpty());
  }
}

TEST(CoseVerifierTest, UnspecifiedSigningAlgorithm) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  cppbor::Map protected_headers;
  protected_headers.add(
      cppbor::Uint(kX5ChainKey),
      cppbor::Array(cppbor::Bstr(Base64Unescape(EcdsaInputs().certs_b64[0]))));
  auto signature = FromJson(
      absl::Substitute(R"json(["b64'$0'", {"b": "c"}, null, "b64'Yw=='"])json",
                       Base64Escape(protected_headers.encode())));
  EXPECT_FALSE(VerifyAndTrack(*verifier, signature, "data", t));
  EXPECT_THAT(
      t.GetFailureStatuses(),
      Contains(FailureStatusIs(FailureStatusCode::kSigningCredentialInvalid,
                               "no COSE algorithm specified")));
}

TEST(CoseVerifierTest, ValidSignatureRsa) {
  // RsaInputs() has an unsupported timestamp, so validate at the given time.
  absl::SimulatedClock clock;
  clock.SetTime(absl::FromUnixSeconds(1721323969 + 100));
  auto verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler(), .clock = &clock});
  TestValidationTracker t;
  auto signature = FromJson(absl::Substitute(
      R"json(["b64'$0'", {"b": "c"}, null, "b64'$1'"])json",
      RsaInputs().protected_headers_b64, RsaInputs().signature_b64));
  EXPECT_THAT(
      VerifyAndTrack(*verifier, signature, Base64Unescape(RsaInputs().data_b64),
                     t),
      Optional(EqualsProto(R"pb(
        cert_serial_number: "7ff2741fd1c6de43b5947a8e65709e9e"
        issuer: "emailAddress=cai-ops@adobe.com,C=US,ST=California,L=San Jose,O=Adobe Inc.,CN=cai-prod"
        certificate_issuer: "CN=Adobe Product Services G3,OU=Adobe Trust Services,O=Adobe Systems Incorporated,C=US"
      )pb")));
  EXPECT_THAT(t.GetFailureStatuses(), IsEmpty());
}

TEST(CoseVerifierTest, InvalidSignatureRsa) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  auto signature = FromJson(absl::Substitute(
      R"json(["b64'$0'", {"b": "c"}, null, "b64'$1'"])json",
      RsaInputs().protected_headers_b64, RsaInputs().signature_b64));
  std::string data = Base64Unescape(RsaInputs().data_b64);
  data[10] ^= 0x1;  // Flip a bit in the signed data.
  TestValidationTracker t;
  EXPECT_THAT(VerifyAndTrack(*verifier, signature, data, t), Eq(std::nullopt));
  EXPECT_THAT(t.GetFailureStatuses(),
              Contains(FailureStatusIs(
                  FailureStatusCode::kClaimSignatureMismatch,
                  "claim signature validation failed; alg=PS256")));
}

TEST(CoseVerifierTest, ValidSignatureEcdsa) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  auto signature = FromJson(absl::Substitute(
      R"json(["b64'$0'", {"b": "c"}, null, "b64'$1'"])json",
      EcdsaInputs().protected_headers_b64, EcdsaInputs().signature_b64));
  EXPECT_THAT(
      VerifyAndTrack(*verifier, signature,
                     Base64Unescape(EcdsaInputs().data_b64), t),
      Optional(EqualsProto(R"pb(
        cert_serial_number: "7024e6247605f1d65f1b477551d4fafcb5ed91e6"
        issuer: "CN=C2PA Signer,OU=FOR TESTING_ONLY,O=C2PA Test Signing Cert,L=Somewhere,ST=CA,C=US"
        certificate_issuer: "CN=Intermediate CA,OU=FOR TESTING_ONLY,O=C2PA Test Intermediate Root CA,L=Somewhere,ST=CA,C=US"
      )pb")));
  EXPECT_THAT(t.GetFailureStatuses(), IsEmpty());
}

TEST(CoseVerifierTest, MalformedProtectedHeadersNotMap) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler()});
  TestValidationTracker t;
  cppbor::Array headers_array;  // Should be a map.
  headers_array.add(cppbor::Bstr("xyz"));
  std::string headers_b64 = Base64Escape(headers_array.encode());
  auto signature = FromJson(
      absl::Substitute(R"json(["b64'$0'", {"b": "c"}, null, "b64'$1'"])json",
                       headers_b64, EcdsaInputs().signature_b64));
  EXPECT_THAT(VerifyAndTrack(*verifier, signature,
                             Base64Unescape(EcdsaInputs().data_b64), t),
              Eq(std::nullopt));
  EXPECT_THAT(t.GetFailureStatuses(),
              Contains(FailureStatusIs(
                  FailureStatusCode::kSigningCredentialInvalid, "not a map")));
}

struct ClaimTimestampNowTestCase {
  absl::string_view time_now;
  bool is_outside_validity = false;
};

constexpr ClaimTimestampNowTestCase kClaimTimestampNowTestCases[] = {
    {.time_now = "2023-11-29T21:33:09+00:00"},
    {.time_now = "2000-11-29T21:33:09+00:00", .is_outside_validity = true},
    {.time_now = "3000-11-29T21:33:09+00:00", .is_outside_validity = true},
};

using ClaimTimestampNowTest = TestWithParam<ClaimTimestampNowTestCase>;

TEST_P(ClaimTimestampNowTest, NoClaimTimestampUseNow) {
  absl::SimulatedClock clock;
  absl::Time time;
  ASSERT_TRUE(
      absl::ParseTime(absl::RFC3339_full, GetParam().time_now, &time, nullptr));
  clock.SetTime(time);
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier({
      .crypto_read_handler =
          CreateTestCryptoReadHandler(LoadTestFile(kTrustAnchors)),
      .clock = &clock,
      .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest,
  });

  TestValidationTracker t;

  auto signature = FromJson(absl::Substitute(
      R"json(["b64'$0'", {"b": "c", "some": {"tstTokens": [{"val": ""}]}}, null, "b64'Yw=='"])json",
      EcdsaInputs().protected_headers_b64));
  VerifyAndTrack(*verifier, signature, "data", t);
  if (GetParam().is_outside_validity) {
    EXPECT_THAT(
        t.GetFailures(),
        ContainsFailure(FailureStatusCode::kClaimSignatureOutsideValidity));
  } else {
    EXPECT_THAT(t.GetFailures(), IsEmpty());
  }
}

INSTANTIATE_TEST_SUITE_P(CoseVerifierTest, ClaimTimestampNowTest,
                         ValuesIn(kClaimTimestampNowTestCases));

TEST(CoseVerifierTest, OcspHeaderButNoAttestedTime) {
  std::unique_ptr<CoseVerifier> verifier = CreateCoseVerifier(
      {.crypto_read_handler = CreateTestCryptoReadHandler(),
       .signature_checks = CoseVerifierSignatureChecks::kDisabledForTest});
  cppbor::Map protected_headers;
  std::string cert = Base64Unescape(EcdsaInputs().certs_b64[0]);
  protected_headers.add(cppbor::Uint(kX5ChainKey), cppbor::Bstr(cert));
  protected_headers.add(cppbor::Uint(kCoseAlgKey), cppbor::Nint(kCoseAlgPs256));
  auto signature = FromJson(absl::Substitute(
      R"json(["b64'$0'", {"rVals": ["b64'Yw=='"]}, null, "b64'Yw=='"])json",
      Base64Escape(protected_headers.encode())));
  TestValidationTracker t;
  VerifyAndTrack(*verifier, signature, "data", t);
  EXPECT_THAT(t.GetInformationals(),
              ContainsInformational(
                  InformationalStatusCode::kSigningCredentialOcspSkipped));
  EXPECT_THAT(t.GetFailureStatuses(), IsEmpty());
}

}  // namespace
}  // namespace credentio
