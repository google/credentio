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

#ifndef THIRD_PARTY_CREDENTIO_GENERATOR_TRACING_MANIFEST_STORE_GENERATOR_H_
#define THIRD_PARTY_CREDENTIO_GENERATOR_TRACING_MANIFEST_STORE_GENERATOR_H_

#include <cstdint>
#include <utility>

#include "absl/base/nullability.h"
#include "absl/functional/any_invocable.h"
#include "absl/log/die_if_null.h"
#include "absl/status/statusor.h"
#include "async/async_context.h"
#include "generator/generator.h"
#include "proto/generator.pb.h"
#include "tracing/labels.h"
#include "tracing/scoped_span.h"
#include "tracing/tracer_factory.h"

namespace credentio {

// A ManifestStoreGenerator decorator that records tracing spans around
// GenerateManifestStore(), GenerateManifestStoreTemplate(), and
// FinalizeManifestStore().
class TracingManifestStoreGenerator : public ManifestStoreGenerator {
 public:
  explicit TracingManifestStoreGenerator(
      const ManifestStoreGenerator* absl_nonnull delegate)
      : delegate_(*ABSL_DIE_IF_NULL(delegate)) {}

  using ManifestStoreGenerator::FinalizeManifestStore;
  using ManifestStoreGenerator::GenerateManifestStore;
  using ManifestStoreGenerator::GenerateManifestStoreTemplate;

  void GenerateManifestStore(
      GenerateManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<GenerateManifestStoreResponse>) &&>
          cb) const override {
    auto tracer = credentio_tracing::GetTracer(
        credentio_tracing::kTracerManifestStoreGenerator, context);
    auto span =
        tracer->StartSpan(credentio_tracing::kSpanGenerateManifestStore);
    credentio_tracing::ScopedSpan scoped_span(span.get());
    auto wrapped_cb =
        [span = std::move(span), cb = std::move(cb)](
            absl::StatusOr<GenerateManifestStoreResponse> result) mutable {
          if (result.ok()) {
            span->SetAttribute(
                credentio_tracing::kAttrManifestStoreSize,
                static_cast<uint64_t>(result->manifest_store().size()));
          }
          span->EndWithStatus(result.status());
          std::move(cb)(std::move(result));
        };
    delegate_.GenerateManifestStore(std::move(request), std::move(context),
                                    std::move(wrapped_cb));
  }

  void GenerateManifestStoreTemplate(
      GenerateManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<ManifestStoreTemplate>) &&> cb)
      const override {
    auto tracer = credentio_tracing::GetTracer(
        credentio_tracing::kTracerManifestStoreGenerator, context);
    auto span = tracer->StartSpan(
        credentio_tracing::kSpanGenerateManifestStoreTemplate);
    credentio_tracing::ScopedSpan scoped_span(span.get());
    auto wrapped_cb =
        [span = std::move(span), cb = std::move(cb)](
            absl::StatusOr<ManifestStoreTemplate> result) mutable {
          if (result.ok() && result->manifest_store_size() > 0) {
            span->SetAttribute(
                credentio_tracing::kAttrManifestStoreSize,
                static_cast<uint64_t>(result->manifest_store_size()));
          }
          span->EndWithStatus(result.status());
          std::move(cb)(std::move(result));
        };
    delegate_.GenerateManifestStoreTemplate(
        std::move(request), std::move(context), std::move(wrapped_cb));
  }

  void FinalizeManifestStore(
      FinalizeManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<FinalizeManifestStoreResponse>) &&>
          cb) const override {
    auto tracer = credentio_tracing::GetTracer(
        credentio_tracing::kTracerManifestStoreGenerator, context);
    auto span =
        tracer->StartSpan(credentio_tracing::kSpanFinalizeManifestStore);
    credentio_tracing::ScopedSpan scoped_span(span.get());
    auto wrapped_cb =
        [span = std::move(span), cb = std::move(cb)](
            absl::StatusOr<FinalizeManifestStoreResponse> result) mutable {
          if (result.ok()) {
            span->SetAttribute(
                credentio_tracing::kAttrManifestStoreSize,
                static_cast<uint64_t>(result->manifest_store().size()));
          }
          span->EndWithStatus(result.status());
          std::move(cb)(std::move(result));
        };
    delegate_.FinalizeManifestStore(std::move(request), std::move(context),
                                    std::move(wrapped_cb));
  }

 private:
  const ManifestStoreGenerator& delegate_;
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_GENERATOR_TRACING_MANIFEST_STORE_GENERATOR_H_
