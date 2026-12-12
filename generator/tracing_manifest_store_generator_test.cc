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

#include "generator/tracing_manifest_store_generator.h"

#include <cstdint>
#include <memory>
#include <utility>

#include "absl/functional/any_invocable.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/synchronization/notification.h"
#include "async/async_context.h"
#include "generator/generator.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "proto/generator.pb.h"
#include "testing/nonprod_generator.h"
#include "testing/proto_test_utils.h"
#include "tracing/labels.h"
#include "tracing/scoped_span.h"
#include "tracing/span.h"
#include "tracing/test_tracing.h"
#include "tracing/thread_context.h"
#include "tracing/tracer_factory.h"

namespace credentio {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::credentio_testing::ParseTextProtoOrDie;
using ::testing::Optional;
using ::testing::UnorderedElementsAre;

MATCHER_P(SpanNamed, name, "") {
  return arg != nullptr && arg->span_name_ == name;
}

class FailingManifestStoreGenerator : public ManifestStoreGenerator {
 public:
  void GenerateManifestStore(
      GenerateManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<GenerateManifestStoreResponse>) &&>
          cb) const override {
    AsyncResolver<GenerateManifestStoreResponse>(std::move(context),
                                                 std::move(cb))
        .Return(absl::UnavailableError("generate unavailable"));
  }

  void GenerateManifestStoreTemplate(
      GenerateManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<ManifestStoreTemplate>) &&> cb)
      const override {
    AsyncResolver<ManifestStoreTemplate>(std::move(context), std::move(cb))
        .Return(absl::UnavailableError("template unavailable"));
  }

  void FinalizeManifestStore(
      FinalizeManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<FinalizeManifestStoreResponse>) &&>
          cb) const override {
    AsyncResolver<FinalizeManifestStoreResponse>(std::move(context),
                                                 std::move(cb))
        .Return(absl::UnavailableError("finalize unavailable"));
  }
};

GenerateManifestStoreRequest CreateTestRequest() {
  return ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
    hard_binding {
      box_hash {
        alg: "sha256"
        boxes { names: "ftyp" hash: "0123456789abcdef0123456789abcdef" }
      }
    }
    actions {
      created {
        digital_source_type: "https://cv.iptc.org/newscodes/digitalsourcetype/computationalCapture"
      }
    }
  )pb");
}

absl::StatusOr<GenerateManifestStoreResponse> GenerateManifestStoreSync(
    const ManifestStoreGenerator& generator,
    GenerateManifestStoreRequest request, AsyncContext context) {
  absl::Notification done;
  absl::StatusOr<GenerateManifestStoreResponse> result;
  generator.GenerateManifestStore(
      std::move(request), std::move(context),
      [&result, &done](absl::StatusOr<GenerateManifestStoreResponse> res) {
        result = std::move(res);
        done.Notify();
      });
  done.WaitForNotification();
  return result;
}

absl::StatusOr<ManifestStoreTemplate> GenerateManifestStoreTemplateSync(
    const ManifestStoreGenerator& generator,
    GenerateManifestStoreRequest request, AsyncContext context) {
  absl::Notification done;
  absl::StatusOr<ManifestStoreTemplate> result;
  generator.GenerateManifestStoreTemplate(
      std::move(request), std::move(context),
      [&result, &done](absl::StatusOr<ManifestStoreTemplate> res) {
        result = std::move(res);
        done.Notify();
      });
  done.WaitForNotification();
  return result;
}

absl::StatusOr<FinalizeManifestStoreResponse> FinalizeManifestStoreSync(
    const ManifestStoreGenerator& generator,
    FinalizeManifestStoreRequest request, AsyncContext context) {
  absl::Notification done;
  absl::StatusOr<FinalizeManifestStoreResponse> result;
  generator.FinalizeManifestStore(
      std::move(request), std::move(context),
      [&result, &done](absl::StatusOr<FinalizeManifestStoreResponse> res) {
        result = std::move(res);
        done.Notify();
      });
  done.WaitForNotification();
  return result;
}

TEST(TracingManifestStoreGeneratorTest, GenerateManifestStoreRecordsSpan) {
  auto tracer_factory =
      std::make_shared<credentio_tracing::TestTracerFactory>();
  AsyncContext context;
  context.SetExtension<credentio_tracing::TracerFactory>(tracer_factory);

  absl::StatusOr<std::unique_ptr<ManifestStoreGenerator>> delegate =
      CreateNonProdManifestStoreGenerator({});
  ABSL_ASSERT_OK(delegate);
  TracingManifestStoreGenerator generator(delegate->get());

  absl::StatusOr<GenerateManifestStoreResponse> response =
      GenerateManifestStoreSync(generator, CreateTestRequest(), context);
  ABSL_ASSERT_OK(response);
  EXPECT_FALSE(response->manifest_store().empty());

  auto tracer = tracer_factory->GetTestTracer(
      credentio_tracing::kTracerManifestStoreGenerator);
  ASSERT_NE(tracer, nullptr);
  auto spans = tracer->GetSpans();
  ASSERT_EQ(spans.size(), 1);
  EXPECT_EQ(spans[0]->span_name_,
            credentio_tracing::kSpanGenerateManifestStore);
  EXPECT_TRUE(spans[0]->ended());
  EXPECT_THAT(spans[0]->status(), IsOk());
  EXPECT_THAT(spans[0]->GetAttribute(credentio_tracing::kAttrManifestStoreSize),
              Optional(credentio_tracing::AttributeValue(
                  static_cast<uint64_t>(response->manifest_store().size()))));
  EXPECT_THAT(
      tracer_factory->GetChildSpans(*spans[0]),
      UnorderedElementsAre(SpanNamed(credentio_tracing::kSpanSign),
                           SpanNamed(credentio_tracing::kSpanCreateTimestamp)));
}

TEST(TracingManifestStoreGeneratorTest,
     GenerateManifestStoreTemplateAndFinalizeRecordSpans) {
  auto tracer_factory =
      std::make_shared<credentio_tracing::TestTracerFactory>();
  AsyncContext context;
  context.SetExtension<credentio_tracing::TracerFactory>(tracer_factory);

  absl::StatusOr<std::unique_ptr<ManifestStoreGenerator>> delegate =
      CreateNonProdManifestStoreGenerator({});
  ABSL_ASSERT_OK(delegate);
  TracingManifestStoreGenerator generator(delegate->get());

  GenerateManifestStoreRequest request = CreateTestRequest();
  absl::StatusOr<ManifestStoreTemplate> manifest_template =
      GenerateManifestStoreTemplateSync(generator, request, context);
  ABSL_ASSERT_OK(manifest_template);
  EXPECT_GT(manifest_template->manifest_store_size(), 0);

  FinalizeManifestStoreRequest finalize_request;
  *finalize_request.mutable_manifest_store_template() = *manifest_template;
  *finalize_request.mutable_hard_binding() = request.hard_binding();
  absl::StatusOr<FinalizeManifestStoreResponse> finalized =
      FinalizeManifestStoreSync(generator, std::move(finalize_request),
                                context);
  ABSL_ASSERT_OK(finalized);
  EXPECT_FALSE(finalized->manifest_store().empty());

  auto tracer = tracer_factory->GetTestTracer(
      credentio_tracing::kTracerManifestStoreGenerator);
  ASSERT_NE(tracer, nullptr);

  auto template_span =
      tracer->GetSpan(credentio_tracing::kSpanGenerateManifestStoreTemplate);
  ASSERT_NE(template_span, nullptr);
  EXPECT_TRUE(template_span->ended());
  EXPECT_THAT(template_span->status(), IsOk());
  EXPECT_THAT(
      template_span->GetAttribute(credentio_tracing::kAttrManifestStoreSize),
      Optional(credentio_tracing::AttributeValue(
          static_cast<uint64_t>(manifest_template->manifest_store_size()))));
  EXPECT_THAT(
      tracer_factory->GetChildSpans(*template_span),
      UnorderedElementsAre(SpanNamed(credentio_tracing::kSpanSign),
                           SpanNamed(credentio_tracing::kSpanCreateTimestamp)));

  auto finalize_span =
      tracer->GetSpan(credentio_tracing::kSpanFinalizeManifestStore);
  ASSERT_NE(finalize_span, nullptr);
  EXPECT_TRUE(finalize_span->ended());
  EXPECT_THAT(finalize_span->status(), IsOk());
  EXPECT_THAT(
      finalize_span->GetAttribute(credentio_tracing::kAttrManifestStoreSize),
      Optional(credentio_tracing::AttributeValue(
          static_cast<uint64_t>(finalized->manifest_store().size()))));
  EXPECT_THAT(
      tracer_factory->GetChildSpans(*finalize_span),
      UnorderedElementsAre(SpanNamed(credentio_tracing::kSpanSign),
                           SpanNamed(credentio_tracing::kSpanCreateTimestamp)));
}

TEST(TracingManifestStoreGeneratorTest, RecordsErrorSpansOnFailure) {
  auto tracer_factory =
      std::make_shared<credentio_tracing::TestTracerFactory>();
  AsyncContext context;
  context.SetExtension<credentio_tracing::TracerFactory>(tracer_factory);

  FailingManifestStoreGenerator delegate;
  TracingManifestStoreGenerator generator(&delegate);

  EXPECT_THAT(GenerateManifestStoreSync(
                  generator, GenerateManifestStoreRequest{}, context),
              StatusIs(absl::StatusCode::kUnavailable, "generate unavailable"));
  EXPECT_THAT(GenerateManifestStoreTemplateSync(
                  generator, GenerateManifestStoreRequest{}, context),
              StatusIs(absl::StatusCode::kUnavailable, "template unavailable"));
  EXPECT_THAT(FinalizeManifestStoreSync(
                  generator, FinalizeManifestStoreRequest{}, context),
              StatusIs(absl::StatusCode::kUnavailable, "finalize unavailable"));

  auto tracer = tracer_factory->GetTestTracer(
      credentio_tracing::kTracerManifestStoreGenerator);
  ASSERT_NE(tracer, nullptr);

  auto generate_span =
      tracer->GetSpan(credentio_tracing::kSpanGenerateManifestStore);
  ASSERT_NE(generate_span, nullptr);
  EXPECT_TRUE(generate_span->ended());
  EXPECT_THAT(generate_span->status(),
              StatusIs(absl::StatusCode::kUnavailable, "generate unavailable"));
  EXPECT_FALSE(
      generate_span->GetAttribute(credentio_tracing::kAttrManifestStoreSize)
          .has_value());

  auto template_span =
      tracer->GetSpan(credentio_tracing::kSpanGenerateManifestStoreTemplate);
  ASSERT_NE(template_span, nullptr);
  EXPECT_TRUE(template_span->ended());
  EXPECT_THAT(template_span->status(),
              StatusIs(absl::StatusCode::kUnavailable, "template unavailable"));
  EXPECT_FALSE(
      template_span->GetAttribute(credentio_tracing::kAttrManifestStoreSize)
          .has_value());

  auto finalize_span =
      tracer->GetSpan(credentio_tracing::kSpanFinalizeManifestStore);
  ASSERT_NE(finalize_span, nullptr);
  EXPECT_TRUE(finalize_span->ended());
  EXPECT_THAT(finalize_span->status(),
              StatusIs(absl::StatusCode::kUnavailable, "finalize unavailable"));
  EXPECT_FALSE(
      finalize_span->GetAttribute(credentio_tracing::kAttrManifestStoreSize)
          .has_value());
}

TEST(TracingManifestStoreGeneratorTest,
     InlineCallbacksRestoreThreadContextBeforeRunning) {
  auto tracer_factory =
      std::make_shared<credentio_tracing::TestTracerFactory>();
  AsyncContext context;
  context.SetExtension<credentio_tracing::TracerFactory>(tracer_factory);

  auto outer_tracer = tracer_factory->GetTracer("outer");
  credentio_tracing::ScopedSpan outer_scope(
      outer_tracer->StartSpan("outer_op"));
  credentio_tracing::Span* outer_span = outer_scope.get();
  ASSERT_NE(outer_span, nullptr);

  absl::StatusOr<std::unique_ptr<ManifestStoreGenerator>> delegate =
      CreateNonProdManifestStoreGenerator({});
  ABSL_ASSERT_OK(delegate);
  TracingManifestStoreGenerator generator(delegate->get());

  bool success_cb_invoked = false;
  generator.GenerateManifestStore(
      CreateTestRequest(), context,
      [&](absl::StatusOr<GenerateManifestStoreResponse> res) {
        success_cb_invoked = true;
        EXPECT_THAT(res, IsOk());
        EXPECT_EQ(credentio_tracing::ThreadContext::GetCurrentSpan(),
                  outer_span);
      });
  EXPECT_TRUE(success_cb_invoked);
  EXPECT_EQ(credentio_tracing::ThreadContext::GetCurrentSpan(), outer_span);

  FailingManifestStoreGenerator failing_delegate;
  TracingManifestStoreGenerator failing_generator(&failing_delegate);
  bool error_cb_invoked = false;
  failing_generator.GenerateManifestStore(
      GenerateManifestStoreRequest{}, context,
      [&](absl::StatusOr<GenerateManifestStoreResponse> res) {
        error_cb_invoked = true;
        EXPECT_THAT(res, StatusIs(absl::StatusCode::kUnavailable));
        EXPECT_EQ(credentio_tracing::ThreadContext::GetCurrentSpan(),
                  outer_span);
      });
  EXPECT_TRUE(error_cb_invoked);
  EXPECT_EQ(credentio_tracing::ThreadContext::GetCurrentSpan(), outer_span);
}

}  // namespace
}  // namespace credentio
