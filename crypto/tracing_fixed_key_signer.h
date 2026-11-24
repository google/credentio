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

#ifndef THIRD_PARTY_CREDENTIO_CRYPTO_TRACING_FIXED_KEY_SIGNER_H_
#define THIRD_PARTY_CREDENTIO_CRYPTO_TRACING_FIXED_KEY_SIGNER_H_

#include <cstdint>
#include <string>
#include <vector>

#include "absl/base/nullability.h"
#include "absl/log/die_if_null.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "async/async_context.h"
#include "crypto/algorithms.h"
#include "crypto/crypto_write_handler.h"
#include "tracing/labels.h"
#include "tracing/tracer_factory.h"

namespace credentio {

// A FixedKeySigner decorator that records a tracing span around Sign().
class TracingFixedKeySigner : public FixedKeySigner {
 public:
  TracingFixedKeySigner(const FixedKeySigner* absl_nonnull delegate,
                        const AsyncContext* absl_nonnull context)
      : delegate_(*ABSL_DIE_IF_NULL(delegate)),
        context_(*ABSL_DIE_IF_NULL(context)) {}

  SigningAlgorithm algorithm() const override { return delegate_.algorithm(); }
  uint64_t max_signature_byte_size() const override {
    return delegate_.max_signature_byte_size();
  }
  const std::vector<std::string>& certificate_chain() const override {
    return delegate_.certificate_chain();
  }
  const std::vector<std::string>& ocsp_responses() const override {
    return delegate_.ocsp_responses();
  }

  absl::StatusOr<SignResponse> Sign(
      absl::string_view to_be_signed) const override {
    auto tracer = credentio_tracing::GetTracer(
        credentio_tracing::kTracerFixedKeySigner, context_);
    auto span = tracer->StartSpan(credentio_tracing::kSpanSign);
    auto response = delegate_.Sign(to_be_signed);
    span->EndWithStatus(response.status());
    return response;
  }

 private:
  const FixedKeySigner& delegate_;
  const AsyncContext& context_;
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_CRYPTO_TRACING_FIXED_KEY_SIGNER_H_
