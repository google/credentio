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

#include "crypto/tracing_fixed_key_signer.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "async/async_context.h"
#include "crypto/algorithms.h"
#include "crypto/crypto_write_handler.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "testing/create_test_crypto_write_handler.h"
#include "tracing/labels.h"
#include "tracing/test_tracing.h"
#include "tracing/tracer_factory.h"

namespace credentio {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::testing::ElementsAreArray;

class FailingFixedKeySigner : public FixedKeySigner {
 public:
  SigningAlgorithm algorithm() const override {
    return SigningAlgorithm::kPs256;
  }
  const std::vector<std::string>& certificate_chain() const override {
    return certificate_chain_;
  }
  const std::vector<std::string>& ocsp_responses() const override {
    return ocsp_responses_;
  }
  uint64_t max_signature_byte_size() const override { return 100; }
  absl::StatusOr<SignResponse> Sign(
      absl::string_view to_be_signed) const override {
    return absl::InternalError("signing failed");
  }

 private:
  std::vector<std::string> certificate_chain_ = {"cert1", "cert2"};
  std::vector<std::string> ocsp_responses_ = {"ocsp1"};
};

TEST(TracingFixedKeySignerTest, DelegatesPropertiesAndSignRecordsSpan) {
  auto tracer_factory =
      std::make_shared<credentio_tracing::TestTracerFactory>();
  AsyncContext context;
  context.SetExtension<credentio_tracing::TracerFactory>(tracer_factory);

  absl::StatusOr<std::unique_ptr<CryptoWriteHandler>> crypto_writer =
      CreateTestCryptoWriteHandler({});
  ABSL_ASSERT_OK(crypto_writer);
  const FixedKeySigner& delegate = (*crypto_writer)->GetSigner();

  TracingFixedKeySigner signer(&delegate, &context);
  EXPECT_EQ(signer.algorithm(), delegate.algorithm());
  EXPECT_EQ(signer.max_signature_byte_size(),
            delegate.max_signature_byte_size());
  EXPECT_THAT(signer.certificate_chain(),
              ElementsAreArray(delegate.certificate_chain()));
  EXPECT_THAT(signer.ocsp_responses(),
              ElementsAreArray(delegate.ocsp_responses()));

  absl::StatusOr<SignResponse> response = signer.Sign("to_be_signed");
  ABSL_ASSERT_OK(response);
  EXPECT_FALSE(response->signature.empty());

  auto tracer =
      tracer_factory->GetTestTracer(credentio_tracing::kTracerFixedKeySigner);
  ASSERT_NE(tracer, nullptr);
  auto spans = tracer->GetSpans();
  ASSERT_EQ(spans.size(), 1);
  EXPECT_EQ(spans[0]->span_name_, credentio_tracing::kSpanSign);
  EXPECT_TRUE(spans[0]->ended());
  EXPECT_THAT(spans[0]->status(), IsOk());
}

TEST(TracingFixedKeySignerTest, SignRecordsErrorSpanOnFailure) {
  auto tracer_factory =
      std::make_shared<credentio_tracing::TestTracerFactory>();
  AsyncContext context;
  context.SetExtension<credentio_tracing::TracerFactory>(tracer_factory);

  FailingFixedKeySigner delegate;
  TracingFixedKeySigner signer(&delegate, &context);

  EXPECT_THAT(signer.Sign("to_be_signed"),
              StatusIs(absl::StatusCode::kInternal, "signing failed"));

  auto tracer =
      tracer_factory->GetTestTracer(credentio_tracing::kTracerFixedKeySigner);
  ASSERT_NE(tracer, nullptr);
  auto spans = tracer->GetSpans();
  ASSERT_EQ(spans.size(), 1);
  EXPECT_EQ(spans[0]->span_name_, credentio_tracing::kSpanSign);
  EXPECT_TRUE(spans[0]->ended());
  EXPECT_THAT(spans[0]->status(),
              StatusIs(absl::StatusCode::kInternal, "signing failed"));
}

}  // namespace
}  // namespace credentio
