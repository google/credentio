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

#ifndef THIRD_PARTY_CREDENTIO_CRYPTO_TRACING_TIMESTAMP_WRITE_HANDLER_H_
#define THIRD_PARTY_CREDENTIO_CRYPTO_TRACING_TIMESTAMP_WRITE_HANDLER_H_

#include <cstdint>
#include <string>
#include <utility>

#include "absl/base/nullability.h"
#include "absl/functional/any_invocable.h"
#include "absl/log/die_if_null.h"
#include "absl/status/statusor.h"
#include "crypto/algorithms.h"
#include "crypto/timestamp_write_handler.h"
#include "tracing/labels.h"
#include "tracing/scoped_span.h"
#include "tracing/tracer_factory.h"

namespace credentio {

// A TimestampWriteHandler decorator that records a tracing span around
// CreateTimestamp().
class TracingTimestampWriteHandler : public TimestampWriteHandler {
 public:
  explicit TracingTimestampWriteHandler(
      const TimestampWriteHandler* absl_nonnull delegate)
      : delegate_(*ABSL_DIE_IF_NULL(delegate)) {}

  void CreateTimestamp(HashAlgorithm hash_algorithm, std::string hashed_message,
                       TimestampWriteHandler::Options options,
                       absl::AnyInvocable<void(absl::StatusOr<std::string>) &&>
                           cb) const override {
    auto tracer = credentio_tracing::GetTracer(
        credentio_tracing::kTracerTimestampWriteHandler, options.async_context);
    auto span = tracer->StartSpan(credentio_tracing::kSpanCreateTimestamp);
    credentio_tracing::ScopedSpan scoped_span(span.get());
    auto wrapped_cb = [span = std::move(span), cb = std::move(cb)](
                          absl::StatusOr<std::string> result) mutable {
      span->EndWithStatus(result.status());
      std::move(cb)(std::move(result));
    };
    delegate_.CreateTimestamp(hash_algorithm, std::move(hashed_message),
                              std::move(options), std::move(wrapped_cb));
  }

  uint64_t max_timestamp_byte_size(
      HashAlgorithm hash_algorithm) const override {
    return delegate_.max_timestamp_byte_size(hash_algorithm);
  }

 private:
  const TimestampWriteHandler& delegate_;
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_CRYPTO_TRACING_TIMESTAMP_WRITE_HANDLER_H_
