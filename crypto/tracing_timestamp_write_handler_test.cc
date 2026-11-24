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

#include "crypto/tracing_timestamp_write_handler.h"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>

#include "absl/functional/any_invocable.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/synchronization/notification.h"
#include "async/async_context.h"
#include "crypto/algorithms.h"
#include "crypto/crypto_write_handler.h"
#include "crypto/default/hasher.h"
#include "crypto/hash.h"
#include "crypto/timestamp_write_handler.h"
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

class FailingTimestampWriteHandler : public TimestampWriteHandler {
 public:
  void CreateTimestamp(HashAlgorithm hash_algorithm, std::string hashed_message,
                       TimestampWriteHandler::Options options,
                       absl::AnyInvocable<void(absl::StatusOr<std::string>) &&>
                           cb) const override {
    AsyncResolver<std::string>(options.async_context, std::move(cb))
        .Return(absl::UnavailableError("timestamping unavailable"));
  }

  uint64_t max_timestamp_byte_size(
      HashAlgorithm hash_algorithm) const override {
    return 1234;
  }
};

absl::StatusOr<std::string> CreateTimestampSync(
    const TimestampWriteHandler& handler, HashAlgorithm hash_algorithm,
    absl::string_view hashed_message, TimestampWriteHandler::Options options) {
  absl::Notification done;
  absl::StatusOr<std::string> result;
  handler.CreateTimestamp(hash_algorithm, std::string(hashed_message),
                          std::move(options),
                          [&result, &done](absl::StatusOr<std::string> res) {
                            result = std::move(res);
                            done.Notify();
                          });
  done.WaitForNotification();
  return result;
}

TEST(TracingTimestampWriteHandlerTest, DelegatesAndCreateTimestampRecordsSpan) {
  auto tracer_factory =
      std::make_shared<credentio_tracing::TestTracerFactory>();
  AsyncContext context;
  context.SetExtension<credentio_tracing::TracerFactory>(tracer_factory);

  absl::StatusOr<std::unique_ptr<CryptoWriteHandler>> crypto_writer =
      CreateTestCryptoWriteHandler({});
  ABSL_ASSERT_OK(crypto_writer);
  TracingTimestampWriteHandler handler(crypto_writer->get());

  EXPECT_EQ(handler.max_timestamp_byte_size(HashAlgorithm::kSha256),
            (*crypto_writer)->max_timestamp_byte_size(HashAlgorithm::kSha256));

  absl::StatusOr<std::unique_ptr<Hasher>> hasher =
      CreateHasher(HashAlgorithm::kSha256);
  ABSL_ASSERT_OK(hasher);
  (*hasher)->Update("message");
  std::string hashed_message = (*hasher)->Digest();

  absl::StatusOr<std::string> timestamp =
      CreateTimestampSync(handler, HashAlgorithm::kSha256, hashed_message,
                          {.async_context = context});
  ABSL_ASSERT_OK(timestamp);
  EXPECT_FALSE(timestamp->empty());

  auto tracer = tracer_factory->GetTestTracer(
      credentio_tracing::kTracerTimestampWriteHandler);
  ASSERT_NE(tracer, nullptr);
  auto spans = tracer->GetSpans();
  ASSERT_EQ(spans.size(), 1);
  EXPECT_EQ(spans[0]->span_name_, credentio_tracing::kSpanCreateTimestamp);
  EXPECT_TRUE(spans[0]->ended());
  EXPECT_THAT(spans[0]->status(), IsOk());
}

TEST(TracingTimestampWriteHandlerTest,
     CreateTimestampRecordsErrorSpanOnFailure) {
  auto tracer_factory =
      std::make_shared<credentio_tracing::TestTracerFactory>();
  AsyncContext context;
  context.SetExtension<credentio_tracing::TracerFactory>(tracer_factory);

  FailingTimestampWriteHandler delegate;
  TracingTimestampWriteHandler handler(&delegate);

  EXPECT_EQ(handler.max_timestamp_byte_size(HashAlgorithm::kSha256), 1234);

  EXPECT_THAT(
      CreateTimestampSync(handler, HashAlgorithm::kSha256, "digest",
                          {.async_context = context}),
      StatusIs(absl::StatusCode::kUnavailable, "timestamping unavailable"));

  auto tracer = tracer_factory->GetTestTracer(
      credentio_tracing::kTracerTimestampWriteHandler);
  ASSERT_NE(tracer, nullptr);
  auto spans = tracer->GetSpans();
  ASSERT_EQ(spans.size(), 1);
  EXPECT_EQ(spans[0]->span_name_, credentio_tracing::kSpanCreateTimestamp);
  EXPECT_TRUE(spans[0]->ended());
  EXPECT_THAT(spans[0]->status(), StatusIs(absl::StatusCode::kUnavailable,
                                           "timestamping unavailable"));
}

}  // namespace
}  // namespace credentio
