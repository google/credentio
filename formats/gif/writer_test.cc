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

#include "formats/gif/writer.h"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>

#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/synchronization/notification.h"
#include "async/async_context.h"
#include "async/test_executor.h"
#include "formats/byte_range.h"
#include "formats/gif/constants.h"
#include "formats/gif/extractor.h"
#include "formats/gif/test_builder.h"
#include "generator/generator.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "proto/generator.pb.h"
#include "riegeli/bytes/string_reader.h"
#include "riegeli/bytes/string_writer.h"
#include "testing/nonprod_generator.h"
#include "tracing/labels.h"
#include "tracing/test_tracing.h"

namespace credentio {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::AllOf;
using ::testing::Field;
using ::testing::Gt;
using ::testing::Optional;
using ::testing::UnorderedElementsAre;

MATCHER_P(SpanNamed, name, "") {
  return arg != nullptr && arg->span_name_ == name;
}

std::string CreateMinimalGif() {
  TestGifBuilder builder;
  builder.AddGifHeader();
  builder.AddLogicalDescriptor(/*has_color_table=*/false);
  builder.AddImageDescriptor(/*has_color_table=*/false);
  builder.AddBlock(kGifTrailerIntroducer);
  return builder.GetAsset();
}

GenerateManifestStoreRequest CreateRequest() {
  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  return request;
}

void VerifyGifWriteSpanTree(
    const credentio_tracing::TestTracerFactory& tracer_factory,
    uint64_t expected_input_size) {
  std::shared_ptr<credentio_tracing::TestTracer> writer_tracer =
      tracer_factory.GetTestTracer(credentio_tracing::kTracerGifWriter);
  ASSERT_NE(writer_tracer, nullptr);

  std::shared_ptr<credentio_tracing::TestRecordedSpan> write_span =
      writer_tracer->GetSpan(credentio_tracing::kSpanWrite);
  ASSERT_NE(write_span, nullptr);
  EXPECT_TRUE(write_span->is_root());
  EXPECT_TRUE(write_span->ended());
  EXPECT_THAT(write_span->status(), IsOk());
  EXPECT_EQ(write_span->GetAttributeAs<uint64_t>(
                credentio_tracing::kAttrInputAssetSize),
            expected_input_size);

  std::shared_ptr<credentio_tracing::TestTracer> hasher_tracer =
      tracer_factory.GetTestTracer(credentio_tracing::kTracerGifHasher);
  ASSERT_NE(hasher_tracer, nullptr);
  std::shared_ptr<credentio_tracing::TestRecordedSpan> digest_span =
      hasher_tracer->GetSpan(credentio_tracing::kSpanDigestGif);
  std::shared_ptr<credentio_tracing::TestTracer> generator_tracer =
      tracer_factory.GetTestTracer(
          credentio_tracing::kTracerManifestStoreGenerator);
  ASSERT_NE(generator_tracer, nullptr);
  std::shared_ptr<credentio_tracing::TestRecordedSpan> template_span =
      generator_tracer->GetSpan(
          credentio_tracing::kSpanGenerateManifestStoreTemplate);
  std::shared_ptr<credentio_tracing::TestRecordedSpan> finalize_span =
      generator_tracer->GetSpan(credentio_tracing::kSpanFinalizeManifestStore);
  std::shared_ptr<credentio_tracing::TestTracer> embedder_tracer =
      tracer_factory.GetTestTracer(credentio_tracing::kTracerGifEmbedder);
  ASSERT_NE(embedder_tracer, nullptr);
  std::shared_ptr<credentio_tracing::TestRecordedSpan> copy_span =
      embedder_tracer->GetSpan(credentio_tracing::kSpanCopyAndEmbed);

  ASSERT_NE(digest_span, nullptr);
  ASSERT_NE(template_span, nullptr);
  ASSERT_NE(finalize_span, nullptr);
  ASSERT_NE(copy_span, nullptr);
  EXPECT_TRUE(digest_span->ended());
  EXPECT_THAT(digest_span->status(), IsOk());
  EXPECT_TRUE(copy_span->ended());
  EXPECT_THAT(copy_span->status(), IsOk());

  EXPECT_THAT(tracer_factory.GetChildSpans(*write_span),
              UnorderedElementsAre(digest_span, template_span, finalize_span,
                                   copy_span));
  EXPECT_EQ(digest_span->GetAttributeAs<uint64_t>(
                credentio_tracing::kAttrInputAssetSize),
            expected_input_size);
  EXPECT_THAT(template_span->GetAttributeAs<uint64_t>(
                  credentio_tracing::kAttrManifestStoreSize),
              Optional(Gt(0)));
  EXPECT_THAT(finalize_span->GetAttributeAs<uint64_t>(
                  credentio_tracing::kAttrManifestStoreSize),
              Optional(Gt(0)));
  EXPECT_EQ(copy_span->GetAttributeAs<uint64_t>(
                credentio_tracing::kAttrInputAssetSize),
            expected_input_size);
  EXPECT_THAT(
      copy_span->GetAttributeAs<uint64_t>(credentio_tracing::kAttrBytesWritten),
      Optional(Gt(expected_input_size)));
  EXPECT_THAT(copy_span->GetAttributeAs<uint64_t>(
                  credentio_tracing::kAttrOutputAssetSize),
              Optional(Gt(expected_input_size)));

  EXPECT_THAT(
      tracer_factory.GetChildSpans(*template_span),
      UnorderedElementsAre(SpanNamed(credentio_tracing::kSpanSign),
                           SpanNamed(credentio_tracing::kSpanCreateTimestamp)));
  EXPECT_THAT(
      tracer_factory.GetChildSpans(*finalize_span),
      UnorderedElementsAre(SpanNamed(credentio_tracing::kSpanSign),
                           SpanNamed(credentio_tracing::kSpanCreateTimestamp)));
}

void ExpectSpanEndedWithStatus(
    const credentio_tracing::TestTracerFactory& tracer_factory,
    absl::string_view tracer_name, absl::string_view span_name,
    absl::StatusCode expected_code) {
  std::shared_ptr<credentio_tracing::TestTracer> tracer =
      tracer_factory.GetTestTracer(tracer_name);
  ASSERT_NE(tracer, nullptr);
  std::shared_ptr<credentio_tracing::TestRecordedSpan> span =
      tracer->GetSpan(span_name);
  ASSERT_NE(span, nullptr);
  EXPECT_TRUE(span->ended());
  EXPECT_THAT(span->status(), StatusIs(expected_code));
}

void ExpectSpanEndedWithStatus(
    const credentio_tracing::TestTracerFactory& tracer_factory,
    absl::string_view span_name, absl::StatusCode expected_code) {
  ExpectSpanEndedWithStatus(tracer_factory, credentio_tracing::kTracerGifWriter,
                            span_name, expected_code);
}

class GifWriterTest : public ::testing::Test {
 protected:
  void SetUp() override {
    absl::StatusOr<std::unique_ptr<ManifestStoreGenerator>> generator =
        CreateNonProdManifestStoreGenerator();
    ABSL_CHECK_OK(generator);
    generator_ = *std::move(generator);
    writer_ = std::make_unique<GifWriter>(generator_.get());
  }

  void TearDown() override {
    credentio_tracing::TestTracerFactory::Unregister();
  }

  std::unique_ptr<ManifestStoreGenerator> generator_;
  std::unique_ptr<GifWriter> writer_;
};

TEST_F(GifWriterTest, TracingSpansRecordedForWrite) {
  std::shared_ptr<credentio_tracing::TestTracerFactory> tracer_factory =
      credentio_tracing::TestTracerFactory::Register();

  std::string image = CreateMinimalGif();
  riegeli::StringReader source(image);
  std::string result;
  riegeli::StringWriter destination(&result);
  GifWriter::OutputMetadata output_metadata;

  EXPECT_THAT(
      writer_->Write(CreateRequest(), &source, &destination, &output_metadata),
      IsOk());
  ASSERT_TRUE(destination.Close());
  EXPECT_TRUE(output_metadata.timestamp_included);

  riegeli::StringReader result_reader(result);
  EXPECT_THAT(GifExtractor().ExtractManifestStoreLocation(result_reader, {}),
              IsOkAndHolds(Optional(AllOf(Field(&ByteRange::offset, Gt(0)),
                                          Field(&ByteRange::length, Gt(0))))));

  SCOPED_TRACE("TracingSpansRecordedForWrite");
  VerifyGifWriteSpanTree(*tracer_factory, image.size());
}

TEST_F(GifWriterTest, TracingSpanTreeSurvivesExecutorHops) {
  std::shared_ptr<credentio_tracing::TestTracerFactory> tracer_factory =
      credentio_tracing::TestTracerFactory::Register();

  std::string image = CreateMinimalGif();
  riegeli::StringReader source(image);
  std::string result;
  riegeli::StringWriter destination(&result);

  ThreadPerTaskExecutor executor;
  absl::Notification done;
  absl::Status write_status;
  writer_->Write(CreateRequest(), &source, &destination,
                 /*output_metadata=*/nullptr, AsyncContext(&executor),
                 [&write_status, &done](absl::Status status) {
                   write_status = std::move(status);
                   done.Notify();
                 });
  done.WaitForNotification();
  EXPECT_THAT(write_status, IsOk());

  SCOPED_TRACE("TracingSpanTreeSurvivesExecutorHops");
  VerifyGifWriteSpanTree(*tracer_factory, image.size());
}

TEST_F(GifWriterTest, TracingSpanRecordsErrorStatusOnFailure) {
  std::shared_ptr<credentio_tracing::TestTracerFactory> tracer_factory =
      credentio_tracing::TestTracerFactory::Register();

  std::string image = CreateMinimalGif();
  riegeli::StringReader source(image);
  std::string result;
  riegeli::StringWriter destination(&result);

  EXPECT_THAT(
      writer_->Write(GenerateManifestStoreRequest{}, &source, &destination),
      StatusIs(absl::StatusCode::kInvalidArgument));

  ExpectSpanEndedWithStatus(*tracer_factory, credentio_tracing::kSpanWrite,
                            absl::StatusCode::kInvalidArgument);
}

TEST_F(GifWriterTest, TracingSpanRecordsErrorStatusOnDigestFailure) {
  std::shared_ptr<credentio_tracing::TestTracerFactory> tracer_factory =
      credentio_tracing::TestTracerFactory::Register();

  riegeli::StringReader source("not a gif");
  std::string result;
  riegeli::StringWriter destination(&result);

  EXPECT_THAT(writer_->Write(CreateRequest(), &source, &destination),
              StatusIs(absl::StatusCode::kInvalidArgument));

  ExpectSpanEndedWithStatus(*tracer_factory, credentio_tracing::kSpanWrite,
                            absl::StatusCode::kInvalidArgument);
  ExpectSpanEndedWithStatus(
      *tracer_factory, credentio_tracing::kTracerGifHasher,
      credentio_tracing::kSpanDigestGif, absl::StatusCode::kInvalidArgument);
}

}  // namespace
}  // namespace credentio
