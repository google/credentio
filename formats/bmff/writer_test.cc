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

#include "formats/bmff/writer.h"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "absl/functional/any_invocable.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/synchronization/notification.h"
#include "async/async_context.h"
#include "async/test_executor.h"
#include "formats/bmff/box_header.h"
#include "formats/bmff/embedder.h"
#include "formats/bmff/test_utils.h"
#include "generator/generator.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "proto/bmff_based_hash_assertion.pb.h"
#include "proto/generator.pb.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/string_reader.h"
#include "riegeli/bytes/string_writer.h"
#include "riegeli/bytes/types.h"
#include "testing/nonprod_generator.h"
#include "testing/proto_test_utils.h"
#include "tracing/labels.h"
#include "tracing/scoped_span.h"
#include "tracing/span.h"
#include "tracing/test_tracing.h"
#include "tracing/thread_context.h"
#include "tracing/tracer.h"

namespace credentio {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::credentio_testing::BadBox;
using ::credentio_testing::Box;
using ::credentio_testing::BoxFlags;
using ::credentio_testing::BoxVersion;
using ::credentio_testing::C2paUuidBox;
using ::credentio_testing::ParseTextProtoOrDie;
using ::testing::AllOf;
using ::testing::ElementsAre;
using ::testing::HasSubstr;
using ::testing::Not;
using ::testing::UnorderedElementsAre;

class NonRandomAccessReader : public riegeli::StringReader<> {
 public:
  using StringReader::StringReader;
  bool SupportsRandomAccess() override { return false; }
};

class NonRandomAccessWriter : public riegeli::StringWriter<> {
 public:
  using StringWriter::StringWriter;
  bool SupportsRandomAccess() override { return false; }
};

class NonReadModeWriter : public riegeli::StringWriter<> {
 public:
  using StringWriter::StringWriter;
  bool SupportsReadMode() override { return false; }
};

MATCHER_P(SpanNamed, name, "") {
  return arg != nullptr && arg->span_name_ == name;
}

std::string CreateMinimalBmffAsset() {
  return absl::StrCat(Box("ftyp", "mp420000"), Box("mdat", "payload"));
}

void VerifyWriteSpanTree(
    const credentio_tracing::TestTracerFactory& tracer_factory) {
  auto writer_tracer =
      tracer_factory.GetTestTracer(credentio_tracing::kTracerBmffWriter);
  ASSERT_NE(writer_tracer, nullptr);

  auto write_span = writer_tracer->GetSpan(credentio_tracing::kSpanWrite);
  ASSERT_NE(write_span, nullptr);
  EXPECT_TRUE(write_span->is_root());
  EXPECT_TRUE(write_span->ended());
  EXPECT_THAT(write_span->status(), IsOk());

  auto write_internal =
      writer_tracer->GetSpan(credentio_tracing::kSpanWriteInternal);
  auto byte_instruction_tracer =
      tracer_factory.GetTestTracer(credentio_tracing::kTracerByteInstruction);
  ASSERT_NE(byte_instruction_tracer, nullptr);
  auto apply_bytes = byte_instruction_tracer->GetSpan(
      credentio_tracing::kSpanApplyByteInstructions);
  ASSERT_NE(write_internal, nullptr);
  ASSERT_NE(apply_bytes, nullptr);
  EXPECT_THAT(tracer_factory.GetChildSpans(*write_span),
              UnorderedElementsAre(write_internal, apply_bytes));

  EXPECT_TRUE(
      write_internal->GetAttribute(credentio_tracing::kAttrInputAssetSize)
          .has_value());
  EXPECT_TRUE(apply_bytes->GetAttribute(credentio_tracing::kAttrInputAssetSize)
                  .has_value());
  EXPECT_TRUE(apply_bytes->GetAttribute(credentio_tracing::kAttrBytesWritten)
                  .has_value());
  EXPECT_TRUE(apply_bytes->GetAttribute(credentio_tracing::kAttrOutputAssetSize)
                  .has_value());

  auto generator_tracer = tracer_factory.GetTestTracer(
      credentio_tracing::kTracerManifestStoreGenerator);
  ASSERT_NE(generator_tracer, nullptr);

  auto template_span = generator_tracer->GetSpan(
      credentio_tracing::kSpanGenerateManifestStoreTemplate);
  auto inspect_span =
      writer_tracer->GetSpan(credentio_tracing::kSpanInspectAndHash);
  auto finalize_span =
      generator_tracer->GetSpan(credentio_tracing::kSpanFinalizeManifestStore);
  ASSERT_NE(template_span, nullptr);
  ASSERT_NE(inspect_span, nullptr);
  ASSERT_NE(finalize_span, nullptr);

  EXPECT_THAT(tracer_factory.GetChildSpans(*write_internal),
              UnorderedElementsAre(template_span, inspect_span, finalize_span));
  EXPECT_TRUE(
      template_span->GetAttribute(credentio_tracing::kAttrManifestStoreSize)
          .has_value());
  EXPECT_TRUE(inspect_span->GetAttribute(credentio_tracing::kAttrInputAssetSize)
                  .has_value());
  EXPECT_TRUE(
      finalize_span->GetAttribute(credentio_tracing::kAttrManifestStoreSize)
          .has_value());

  auto template_children = tracer_factory.GetChildSpans(*template_span);
  EXPECT_THAT(
      template_children,
      UnorderedElementsAre(SpanNamed(credentio_tracing::kSpanSign),
                           SpanNamed(credentio_tracing::kSpanCreateTimestamp)));

  auto finalize_children = tracer_factory.GetChildSpans(*finalize_span);
  EXPECT_THAT(
      finalize_children,
      UnorderedElementsAre(SpanNamed(credentio_tracing::kSpanSign),
                           SpanNamed(credentio_tracing::kSpanCreateTimestamp)));
}

// Verifies that `span_name` on `tracer` was recorded, has ended, and carries an
// error status matching `expected_code` and `expected_message`.
testing::AssertionResult VerifyEndedErrorSpan(
    const credentio_tracing::TestTracer& tracer, absl::string_view span_name,
    absl::StatusCode expected_code, absl::string_view expected_message) {
  std::shared_ptr<credentio_tracing::TestRecordedSpan> span =
      tracer.GetSpan(span_name);
  if (span == nullptr) {
    return testing::AssertionFailure() << span_name << " span is null";
  }
  if (!span->ended()) {
    return testing::AssertionFailure() << span_name << " span has not ended";
  }
  const absl::Status status = span->status();
  if (status.code() != expected_code ||
      !absl::StrContains(status.message(), expected_message)) {
    return testing::AssertionFailure()
           << span_name << " span status mismatch: expected code "
           << expected_code << " and message containing \"" << expected_message
           << "\", but got: " << status;
  }
  return testing::AssertionSuccess();
}

// Verifies that `kSpanWrite` (root) and child `kSpanWriteInternal` spans on
// `kTracerBmffWriter` have ended with `expected_code` and `expected_message`.
testing::AssertionResult VerifyWriteInternalErrorSpans(
    const credentio_tracing::TestTracerFactory& tracer_factory,
    absl::StatusCode expected_code, absl::string_view expected_message) {
  std::shared_ptr<credentio_tracing::TestTracer> tracer =
      tracer_factory.GetTestTracer(credentio_tracing::kTracerBmffWriter);
  if (tracer == nullptr) {
    return testing::AssertionFailure()
           << "tracer '" << credentio_tracing::kTracerBmffWriter << "' is null";
  }

  testing::AssertionResult write_result = VerifyEndedErrorSpan(
      *tracer, credentio_tracing::kSpanWrite, expected_code, expected_message);
  if (!write_result) {
    return write_result;
  }
  testing::AssertionResult write_internal_result =
      VerifyEndedErrorSpan(*tracer, credentio_tracing::kSpanWriteInternal,
                           expected_code, expected_message);
  if (!write_internal_result) {
    return write_internal_result;
  }

  std::shared_ptr<credentio_tracing::TestRecordedSpan> write_span =
      tracer->GetSpan(credentio_tracing::kSpanWrite);
  std::shared_ptr<credentio_tracing::TestRecordedSpan> write_internal_span =
      tracer->GetSpan(credentio_tracing::kSpanWriteInternal);
  if (!write_span->is_root()) {
    return testing::AssertionFailure() << "kSpanWrite is not a root span";
  }
  if (!write_internal_span->IsChildOf(*write_span)) {
    return testing::AssertionFailure()
           << "kSpanWriteInternal is not a child of kSpanWrite";
  }
  return testing::AssertionSuccess();
}

class BmffWriterTest : public testing::Test {
 protected:
  void SetUp() override {
    auto generator = CreateNonProdManifestStoreGenerator({});
    ABSL_ASSERT_OK(generator);
    generator_ = *std::move(generator);
    writer_ = std::make_unique<BmffWriter>(generator_.get());
  }

  void TearDown() override {
    credentio_tracing::TestTracerFactory::Unregister();
  }

  std::unique_ptr<ManifestStoreGenerator> generator_;
  std::unique_ptr<BmffWriter> writer_;
};

TEST_F(BmffWriterTest, TracingSpansRecordedForWrite) {
  auto tracer_factory = credentio_tracing::TestTracerFactory::Register();

  std::string input = CreateMinimalBmffAsset();
  riegeli::StringReader source(input);
  ABSL_ASSERT_OK(source.status());

  std::string output;
  riegeli::StringWriter destination(&output);
  ABSL_ASSERT_OK(destination.status());

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions {
              created { action_metadata { description: "sync tracing test" } }
            }
          )pb"),
          &source, &destination),
      IsOk());

  VerifyWriteSpanTree(*tracer_factory);
}

TEST_F(BmffWriterTest, TracingSpansRecordedForInPlaceWrite) {
  auto tracer_factory = credentio_tracing::TestTracerFactory::Register();

  std::string asset_bytes = CreateMinimalBmffAsset();
  riegeli::StringWriter asset(
      &asset_bytes, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset.status());

  EXPECT_THAT(writer_->Write(
                  ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
                    actions {
                      created {
                        action_metadata { description: "in-place tracing test" }
                      }
                    }
                  )pb"),
                  &asset),
              IsOk());

  VerifyWriteSpanTree(*tracer_factory);
}

TEST_F(BmffWriterTest, TracingSpanTreeSurvivesExecutorHops) {
  auto tracer_factory = credentio_tracing::TestTracerFactory::Register();

  std::string input = CreateMinimalBmffAsset();
  riegeli::StringReader source(input);
  ABSL_ASSERT_OK(source.status());

  std::string output;
  riegeli::StringWriter destination(&output);
  ABSL_ASSERT_OK(destination.status());

  ThreadPerTaskExecutor executor;
  absl::Notification done;
  absl::Status write_status;
  writer_->Write(
      ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
        actions {
          created { action_metadata { description: "async tracing test" } }
        }
      )pb"),
      &source, &destination, /*output_metadata=*/nullptr,
      AsyncContext(&executor), [&write_status, &done](absl::Status status) {
        write_status = std::move(status);
        done.Notify();
      });
  done.WaitForNotification();
  EXPECT_THAT(write_status, IsOk());

  VerifyWriteSpanTree(*tracer_factory);
}

TEST_F(BmffWriterTest, TracingSpanRecordsErrorStatusOnFailure) {
  auto tracer_factory = credentio_tracing::TestTracerFactory::Register();

  std::string input = CreateMinimalBmffAsset();
  riegeli::StringReader source(input);
  ABSL_ASSERT_OK(source.status());

  std::string output;
  riegeli::StringWriter destination(&output);
  ABSL_ASSERT_OK(destination.status());

  // Empty request (missing actions) fails in WriteInternal.
  EXPECT_THAT(
      writer_->Write(GenerateManifestStoreRequest{}, &source, &destination),
      StatusIs(absl::StatusCode::kInvalidArgument));

  auto tracer =
      tracer_factory->GetTestTracer(credentio_tracing::kTracerBmffWriter);
  ASSERT_NE(tracer, nullptr);
  auto write_span = tracer->GetSpan(credentio_tracing::kSpanWrite);
  ASSERT_NE(write_span, nullptr);
  EXPECT_TRUE(write_span->ended());
  EXPECT_THAT(write_span->status(),
              StatusIs(absl::StatusCode::kInvalidArgument));

  auto write_internal_span =
      tracer->GetSpan(credentio_tracing::kSpanWriteInternal);
  ASSERT_NE(write_internal_span, nullptr);
  EXPECT_TRUE(write_internal_span->ended());
  EXPECT_THAT(write_internal_span->status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

class NullReadModeStringWriter : public riegeli::StringWriter<> {
 public:
  using riegeli::StringWriter<>::StringWriter;

 protected:
  riegeli::Reader* ReadModeImpl(riegeli::Position initial_pos) override {
    return nullptr;
  }
};

class FailingReadModeStringWriter : public riegeli::StringWriter<> {
 public:
  using riegeli::StringWriter<>::StringWriter;

 protected:
  riegeli::Reader* ReadModeImpl(riegeli::Position initial_pos) override {
    riegeli::Reader* reader =
        riegeli::StringWriter<>::ReadModeImpl(initial_pos);
    if (reader != nullptr) {
      reader->Fail(absl::DataLossError("injected reader failure"));
    }
    return reader;
  }
};

TEST_F(BmffWriterTest, WriteInPlaceFailedAssetReturnsError) {
  std::string asset_bytes = CreateMinimalBmffAsset();
  riegeli::StringWriter asset(
      &asset_bytes, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset.status());
  // A failed writer still reports `SupportsReadMode()`, but `ReadMode()`
  // returns nullptr.
  asset.Fail(absl::DataLossError("injected failure"));

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test only" } } }
          )pb"),
          &asset),
      StatusIs(absl::StatusCode::kDataLoss, HasSubstr("injected failure")));
}

TEST_F(BmffWriterTest, WriteInPlaceNullReadModeReturnsInternalError) {
  std::string asset_bytes = CreateMinimalBmffAsset();
  NullReadModeStringWriter asset(
      &asset_bytes, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset.status());

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test only" } } }
          )pb"),
          &asset),
      StatusIs(absl::StatusCode::kInternal,
               HasSubstr("failed to read from asset")));
}

TEST_F(BmffWriterTest, WriteInPlaceFailedReadModeReaderReturnsError) {
  std::string asset_bytes = CreateMinimalBmffAsset();
  FailingReadModeStringWriter asset(
      &asset_bytes, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset.status());

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test only" } } }
          )pb"),
          &asset),
      StatusIs(absl::StatusCode::kDataLoss,
               HasSubstr("injected reader failure")));
}

class StaticManifestStoreGenerator : public ManifestStoreGenerator {
 public:
  explicit StaticManifestStoreGenerator(int64_t manifest_size)
      : manifest_size_(manifest_size) {}

  void GenerateManifestStore(
      GenerateManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<GenerateManifestStoreResponse>) &&>
          cb) const override {
    GenerateManifestStoreResponse response;
    response.set_manifest_store(std::string(manifest_size_, 'm'));
    AsyncResolver<GenerateManifestStoreResponse>(std::move(context),
                                                 std::move(cb))
        .Return(std::move(response));
  }

  void GenerateManifestStoreTemplate(
      GenerateManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<ManifestStoreTemplate>) &&> cb)
      const override {
    ManifestStoreTemplate response;
    response.set_manifest_store_size(manifest_size_);
    AsyncResolver<ManifestStoreTemplate>(std::move(context), std::move(cb))
        .Return(std::move(response));
  }

  void FinalizeManifestStore(
      FinalizeManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<FinalizeManifestStoreResponse>) &&>
          cb) const override {
    FinalizeManifestStoreResponse response;
    response.set_manifest_store(std::string(manifest_size_, 'm'));
    AsyncResolver<FinalizeManifestStoreResponse>(std::move(context),
                                                 std::move(cb))
        .Return(std::move(response));
  }

 private:
  int64_t manifest_size_;
};

class MisbehavingManifestStoreGenerator : public ManifestStoreGenerator {
 public:
  void GenerateManifestStore(
      GenerateManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<GenerateManifestStoreResponse>) &&>
          cb) const override {
    AsyncResolver<GenerateManifestStoreResponse>(std::move(context),
                                                 std::move(cb))
        .Return(GenerateManifestStoreResponse());
  }

  void GenerateManifestStoreTemplate(
      GenerateManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<ManifestStoreTemplate>) &&> cb)
      const override {
    ManifestStoreTemplate response;
    response.set_manifest_store_size(100);
    AsyncResolver<ManifestStoreTemplate>(std::move(context), std::move(cb))
        .Return(std::move(response));
  }

  void FinalizeManifestStore(
      FinalizeManifestStoreRequest request, AsyncContext context,
      absl::AnyInvocable<void(absl::StatusOr<FinalizeManifestStoreResponse>) &&>
          cb) const override {
    FinalizeManifestStoreResponse response;
    response.set_manifest_store(std::string(101, 'm'));
    AsyncResolver<FinalizeManifestStoreResponse>(std::move(context),
                                                 std::move(cb))
        .Return(std::move(response));
  }
};

TEST_F(BmffWriterTest, WriteSourceNotAtStartFails) {
  std::string input = "some data";
  riegeli::StringReader source(input);
  ABSL_ASSERT_OK(source.status());
  ASSERT_TRUE(source.Seek(1));  // Move position away from the start.

  std::string output;
  riegeli::StringWriter destination(&output);
  ABSL_ASSERT_OK(destination.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");

  EXPECT_THAT(writer_->Write(request, &source, &destination),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("source must be positioned at the start")));

  ASSERT_TRUE(source.Close());
  ASSERT_TRUE(destination.Close());
}

TEST_F(BmffWriterTest, WriteSourceNotRandomAccess) {
  class NonRandomAccessReader : public riegeli::StringReader<> {
   public:
    using StringReader::StringReader;
    bool SupportsRandomAccess() override { return false; }
  };

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  std::string input = CreateMinimalBmffAsset();
  NonRandomAccessReader source(input);
  std::string result;
  riegeli::StringWriter destination(&result);
  EXPECT_THAT(writer_->Write(request, &source, &destination),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("source does not support random access")));
}

TEST_F(BmffWriterTest, WriteAssetNotRandomAccess) {
  class NonRandomAccessWriter : public riegeli::StringWriter<> {
   public:
    using StringWriter::StringWriter;
    bool SupportsRandomAccess() override { return false; }
  };

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  std::string asset_bytes = CreateMinimalBmffAsset();
  NonRandomAccessWriter asset(&asset_bytes);
  EXPECT_THAT(writer_->Write(request, &asset),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("asset does not support random access")));
}

TEST_F(BmffWriterTest, WriteAssetNotReadMode) {
  class NonReadModeWriter : public riegeli::StringWriter<> {
   public:
    using StringWriter::StringWriter;
    bool SupportsReadMode() override { return false; }
  };

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  std::string asset_bytes = CreateMinimalBmffAsset();
  NonReadModeWriter asset(
      &asset_bytes, riegeli::StringWriterBase::Options().set_append(true));
  EXPECT_THAT(writer_->Write(request, &asset),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("asset does not support read mode")));
}

TEST_F(BmffWriterTest, WriteNoActionsFails) {
  std::string input = CreateMinimalBmffAsset();
  riegeli::StringReader source(input);
  ABSL_ASSERT_OK(source.status());
  std::string output;
  riegeli::StringWriter destination(&output);
  ABSL_ASSERT_OK(destination.status());

  GenerateManifestStoreRequest request;
  EXPECT_THAT(writer_->Write(request, &source, &destination),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("must include `actions`")));
}

TEST_F(BmffWriterTest, WriteNeitherCreatedNorOpenedFails) {
  std::string input = CreateMinimalBmffAsset();
  riegeli::StringReader source(input);
  ABSL_ASSERT_OK(source.status());
  std::string output;
  riegeli::StringWriter destination(&output);
  ABSL_ASSERT_OK(destination.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions();
  EXPECT_THAT(
      writer_->Write(request, &source, &destination),
      StatusIs(
          absl::StatusCode::kInvalidArgument,
          HasSubstr(
              "request must include an inception action (created or opened)")));
}

TEST_F(BmffWriterTest, WriteWithNonBmffHardBindingFails) {
  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  request.mutable_hard_binding();

  std::string input = CreateMinimalBmffAsset();
  riegeli::StringReader source(input);
  ABSL_ASSERT_OK(source.status());
  std::string result;
  riegeli::StringWriter destination(&result);
  ABSL_ASSERT_OK(destination.status());

  EXPECT_THAT(writer_->Write(request, &source, &destination),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("must be a `bmff_based_hash` assertion")));
}

TEST_F(BmffWriterTest, ProducesCorrectInstructionsForExactlySizedFreeBox) {
  int64_t manifest_size = 500;
  int64_t c2pa_atom_size = CalculateC2paSizeBmff(manifest_size);

  StaticManifestStoreGenerator generator(manifest_size);
  BmffWriter writer(&generator);

  std::string asset_data =
      absl::StrCat(Box("ftyp", "0000000000"),
                   Box("free", std::string(c2pa_atom_size - 8, '\0')),
                   Box("mdat", "0000000000"));

  uint64_t original_file_size = asset_data.size();

  riegeli::StringWriter asset_writer(
      &asset_data, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset_writer.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");

  EXPECT_THAT(writer.Write(request, &asset_writer), IsOk());
  ASSERT_TRUE(asset_writer.Close());

  EXPECT_EQ(asset_data.size(), original_file_size);

  riegeli::StringReader asset_reader(asset_data);
  ABSL_ASSERT_OK(asset_reader.status());

  std::vector<std::string> atoms;
  EXPECT_THAT(IterateOverBmffBoxes(
                  asset_reader,
                  [&atoms, &asset_reader](const BmffBoxHeader& header) {
                    atoms.push_back(header.type);
                    asset_reader.Seek(header.start + header.box_size);
                    return true;
                  }),
              IsOk());
  EXPECT_THAT(atoms, ElementsAre("ftyp", "uuid", "mdat"));
}

TEST_F(BmffWriterTest, ProducesCorrectInstructionsForLargeFreeBox) {
  int64_t manifest_size = 500;
  int64_t c2pa_atom_size = CalculateC2paSizeBmff(manifest_size);
  int64_t free_box_size = c2pa_atom_size + 50;

  StaticManifestStoreGenerator generator(manifest_size);
  BmffWriter writer(&generator);

  std::string asset_data =
      absl::StrCat(Box("ftyp", "0000000000"),
                   Box("free", std::string(free_box_size - 8, '\0')),
                   Box("mdat", "0000000000"));
  uint64_t original_file_size = asset_data.size();

  riegeli::StringWriter asset_writer(
      &asset_data, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset_writer.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");

  EXPECT_THAT(writer.Write(request, &asset_writer), IsOk());
  ASSERT_TRUE(asset_writer.Close());

  EXPECT_EQ(asset_data.size(), original_file_size);

  riegeli::StringReader asset_reader(asset_data);
  ABSL_ASSERT_OK(asset_reader.status());

  std::vector<std::string> atoms;
  EXPECT_THAT(IterateOverBmffBoxes(
                  asset_reader,
                  [&atoms, &asset_reader](const BmffBoxHeader& header) {
                    atoms.push_back(header.type);
                    asset_reader.Seek(header.start + header.box_size);
                    return true;
                  }),
              IsOk());
  EXPECT_THAT(atoms, ElementsAre("ftyp", "uuid", "free", "mdat"));
}

TEST_F(BmffWriterTest, ProducesCorrectInstructionsForSlightlyLargerFreeBox) {
  int64_t manifest_size = 500;
  int64_t c2pa_atom_size = CalculateC2paSizeBmff(manifest_size);
  int64_t free_box_size = c2pa_atom_size + 15;

  StaticManifestStoreGenerator generator(manifest_size);
  BmffWriter writer(&generator);

  std::string asset_data =
      absl::StrCat(Box("ftyp", "0000000000"),
                   Box("free", std::string(free_box_size - 8, '\0')),
                   Box("mdat", "0000000000"));

  uint64_t original_file_size = asset_data.size();

  riegeli::StringWriter asset_writer(
      &asset_data, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset_writer.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");

  EXPECT_THAT(writer.Write(request, &asset_writer), IsOk());
  ASSERT_TRUE(asset_writer.Close());

  EXPECT_EQ(asset_data.size(), original_file_size);

  riegeli::StringReader asset_reader(asset_data);
  ABSL_ASSERT_OK(asset_reader.status());

  std::vector<std::string> atoms;
  EXPECT_THAT(IterateOverBmffBoxes(
                  asset_reader,
                  [&atoms, &asset_reader](const BmffBoxHeader& header) {
                    atoms.push_back(header.type);
                    asset_reader.Seek(header.start + header.box_size);
                    return true;
                  }),
              IsOk());
  EXPECT_THAT(atoms, ElementsAre("ftyp", "uuid", "mdat"));
}

TEST_F(BmffWriterTest, NegativeMaxBytesToShiftFails) {
  int64_t manifest_size = 500;
  StaticManifestStoreGenerator generator(manifest_size);
  BmffWriter writer(&generator);

  std::string asset_data =
      absl::StrCat(Box("ftyp", "0000000000"), Box("mdat", "0000000000"));
  riegeli::StringWriter asset_writer(
      &asset_data, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset_writer.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  request.mutable_options()->set_max_bytes_to_shift(-1);

  EXPECT_THAT(writer.Write(request, &asset_writer),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("max_bytes_to_shift must be non-negative")));
}

TEST_F(BmffWriterTest, ExceedsMaxBytesToShiftFailsWithDetailedError) {
  int64_t manifest_size = 500;
  StaticManifestStoreGenerator generator(manifest_size);
  BmffWriter writer(&generator);

  // Free box is 50 bytes, but manifest atom is larger (~532 bytes).
  std::string asset_data = absl::StrCat(Box("ftyp", "0000000000"),
                                        Box("free", std::string(42, '\0')),
                                        Box("mdat", "0123456789"));
  riegeli::StringWriter asset_writer(
      &asset_data, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset_writer.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  request.mutable_options()->set_max_bytes_to_shift(0);

  EXPECT_THAT(
      writer.Write(request, &asset_writer),
      StatusIs(
          absl::StatusCode::kInvalidArgument,
          HasSubstr(
              "embedding requires shifting 18 bytes, which exceeds the limit "
              "of 0 bytes (pre-allocated manifest size: 50 bytes, final "
              "manifest size: 545 bytes)")));
}

TEST_F(BmffWriterTest, MaxBytesToShiftZeroSucceedsWhenNoShiftingRequired) {
  int64_t manifest_size = 500;
  int64_t c2pa_atom_size = CalculateC2paSizeBmff(manifest_size);
  StaticManifestStoreGenerator generator(manifest_size);
  BmffWriter writer(&generator);

  std::string asset_data =
      absl::StrCat(Box("ftyp", "0000000000"),
                   Box("free", std::string(c2pa_atom_size - 8, '\0')),
                   Box("mdat", "0123456789"));
  riegeli::StringWriter asset_writer(
      &asset_data, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset_writer.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  request.mutable_options()->set_max_bytes_to_shift(0);

  EXPECT_THAT(writer.Write(request, &asset_writer), IsOk());
  ASSERT_TRUE(asset_writer.Close());
}

TEST_F(BmffWriterTest, MaxBytesToShiftSucceedsWhenWithinLimit) {
  int64_t manifest_size = 500;
  StaticManifestStoreGenerator generator(manifest_size);
  BmffWriter writer(&generator);

  std::string asset_data = absl::StrCat(Box("ftyp", "0000000000"),
                                        Box("free", std::string(42, '\0')),
                                        Box("mdat", "0123456789"));
  riegeli::StringWriter asset_writer(
      &asset_data, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset_writer.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  request.mutable_options()->set_max_bytes_to_shift(100);

  EXPECT_THAT(writer.Write(request, &asset_writer), IsOk());
  ASSERT_TRUE(asset_writer.Close());
}

TEST_F(BmffWriterTest, CopyWriteIgnoresMaxBytesToShift) {
  int64_t manifest_size = 500;
  StaticManifestStoreGenerator generator(manifest_size);
  BmffWriter writer(&generator);

  std::string asset_data = absl::StrCat(Box("ftyp", "0000000000"),
                                        Box("free", std::string(42, '\0')),
                                        Box("mdat", "0123456789"));
  riegeli::StringReader asset_reader(asset_data);
  ABSL_ASSERT_OK(asset_reader.status());

  std::string output_data;
  riegeli::StringWriter destination(&output_data);
  ABSL_ASSERT_OK(destination.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  request.mutable_options()->set_max_bytes_to_shift(0);

  EXPECT_THAT(writer.Write(request, &asset_reader, &destination), IsOk());
  ASSERT_TRUE(destination.Close());
}

TEST_F(BmffWriterTest,
       FailsWithResourceExhaustedWhenClientHardBindingHasInsufficientSpace) {
  int64_t manifest_size = 500;
  int64_t free_box_size = CalculateC2paSizeBmff(manifest_size) - 100;

  StaticManifestStoreGenerator generator(manifest_size);
  BmffWriter writer(&generator);

  std::string asset_data =
      absl::StrCat(Box("ftyp", "0000000000"),
                   Box("free", std::string(free_box_size - 8, '\0')),
                   Box("mdat", "0000000000"));

  uint64_t original_file_size = asset_data.size();

  riegeli::StringWriter asset_writer(
      &asset_data, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset_writer.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  auto* bmff_hash = request.mutable_hard_binding()->mutable_bmff_based_hash();
  bmff_hash->set_alg("sha256");
  auto* merkle = bmff_hash->add_merkles();
  merkle->set_unique_id(1);
  merkle->set_local_id(1);
  merkle->set_count(1);
  merkle->set_alg("sha256");
  merkle->add_hashes("01234567890123456789012345678901");
  merkle->set_fixed_block_size(1024 * 1024);

  EXPECT_THAT(writer.Write(request, &asset_writer),
              StatusIs(absl::StatusCode::kResourceExhausted));
  ASSERT_TRUE(asset_writer.Close());

  EXPECT_EQ(asset_data.size(), original_file_size);

  riegeli::StringReader asset_reader(asset_data);
  ABSL_ASSERT_OK(asset_reader.status());

  std::vector<std::string> atoms;
  EXPECT_THAT(IterateOverBmffBoxes(
                  asset_reader,
                  [&atoms, &asset_reader](const BmffBoxHeader& header) {
                    atoms.push_back(header.type);
                    asset_reader.Seek(header.start + header.box_size);
                    return true;
                  }),
              IsOk());
  EXPECT_THAT(atoms, ElementsAre("ftyp", "free", "mdat"));
}

TEST_F(BmffWriterTest,
       FailsWithResourceExhaustedWhenClientHardBindingHasNoInsertionSpace) {
  int64_t manifest_size = 500;

  StaticManifestStoreGenerator generator(manifest_size);
  BmffWriter writer(&generator);

  // Asset data with no free box (insertion_point.length == 0).
  std::string asset_data =
      absl::StrCat(Box("ftyp", "0000000000"), Box("mdat", "0000000000"));

  uint64_t original_file_size = asset_data.size();

  riegeli::StringWriter asset_writer(
      &asset_data, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset_writer.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  auto* bmff_hash = request.mutable_hard_binding()->mutable_bmff_based_hash();
  bmff_hash->set_alg("sha256");
  auto* merkle = bmff_hash->add_merkles();
  merkle->set_unique_id(1);
  merkle->set_local_id(1);
  merkle->set_count(1);
  merkle->set_alg("sha256");
  merkle->add_hashes("01234567890123456789012345678901");
  merkle->set_fixed_block_size(1024 * 1024);

  EXPECT_THAT(writer.Write(request, &asset_writer),
              StatusIs(absl::StatusCode::kResourceExhausted));
  ASSERT_TRUE(asset_writer.Close());

  EXPECT_EQ(asset_data.size(), original_file_size);

  riegeli::StringReader asset_reader(asset_data);
  ABSL_ASSERT_OK(asset_reader.status());

  std::vector<std::string> atoms;
  EXPECT_THAT(IterateOverBmffBoxes(
                  asset_reader,
                  [&atoms, &asset_reader](const BmffBoxHeader& header) {
                    atoms.push_back(header.type);
                    asset_reader.Seek(header.start + header.box_size);
                    return true;
                  }),
              IsOk());
  EXPECT_THAT(atoms, ElementsAre("ftyp", "mdat"));
}

TEST_F(BmffWriterTest, WritesSuccessfullyWhenClientSuppliesHardBinding) {
  int64_t manifest_size = 500;
  int64_t free_box_size = CalculateC2paSizeBmff(manifest_size) + 100;

  StaticManifestStoreGenerator generator(manifest_size);
  BmffWriter writer(&generator);

  std::string asset_data =
      absl::StrCat(Box("ftyp", "0000000000"),
                   Box("free", std::string(free_box_size - 8, '\0')),
                   Box("mdat", "0000000000"));

  uint64_t original_file_size = asset_data.size();

  riegeli::StringWriter asset_writer(
      &asset_data, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset_writer.status());

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");
  auto* bmff_hash = request.mutable_hard_binding()->mutable_bmff_based_hash();
  bmff_hash->set_alg("sha256");
  auto* merkle = bmff_hash->add_merkles();
  merkle->set_unique_id(1);
  merkle->set_local_id(1);
  merkle->set_count(1);
  merkle->set_alg("sha256");
  merkle->add_hashes("01234567890123456789012345678901");
  merkle->set_fixed_block_size(1024 * 1024);

  EXPECT_THAT(writer.Write(request, &asset_writer), IsOk());
  ASSERT_TRUE(asset_writer.Close());

  EXPECT_EQ(asset_data.size(), original_file_size);

  riegeli::StringReader asset_reader(asset_data);
  ABSL_ASSERT_OK(asset_reader.status());

  std::vector<std::string> atoms;
  EXPECT_THAT(IterateOverBmffBoxes(
                  asset_reader,
                  [&atoms, &asset_reader](const BmffBoxHeader& header) {
                    atoms.push_back(header.type);
                    asset_reader.Seek(header.start + header.box_size);
                    return true;
                  }),
              IsOk());
  EXPECT_THAT(atoms, ElementsAre("ftyp", "uuid", "free", "mdat"));
}

TEST_F(BmffWriterTest, WriteRejectsOffsetEntryCountExceedingData) {
  // A `co64` box that declares 2^32 - 1 entries but contains only one.
  std::string co64_payload =
      absl::StrCat(BoxVersion(0), BoxFlags(0), "\xff\xff\xff\xff");
  co64_payload.append(8, '\0');
  std::string co64_box = Box("co64", co64_payload);
  std::string moov_box =
      Box("moov", Box("trak", Box("mdia", Box("minf", Box("stbl", co64_box)))));
  std::string asset_data = absl::StrCat(Box("ftyp", "isom0000"), moov_box,
                                        Box("mdat", "0000000000"));
  riegeli::StringReader source(asset_data);
  std::string result;
  riegeli::StringWriter destination(&result);

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");

  EXPECT_THAT(writer_->Write(request, &source, &destination),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("entry count 4294967295 exceeds the "
                                 "remaining")));
}

TEST_F(BmffWriterTest, GenerateManifestStoreFailsMismatchSize) {
  std::string asset_data = Box("ftyp", "0000") + Box("moov", "test");
  riegeli::StringWriter asset_writer(
      &asset_data, riegeli::StringWriterBase::Options().set_append(true));
  MisbehavingManifestStoreGenerator generator;
  BmffWriter writer(&generator);

  GenerateManifestStoreRequest request;
  request.mutable_actions()
      ->mutable_created()
      ->mutable_action_metadata()
      ->set_description("test only");

  EXPECT_THAT(
      writer.Write(request, &asset_writer),
      StatusIs(absl::StatusCode::kInternal,
               HasSubstr("manifest store size does not match template")));
}

TEST_F(BmffWriterTest,
       WriteFailsAndRecordsErrorSpanWhenSourceDoesNotSupportRandomAccess) {
  auto tracer_factory = credentio_tracing::TestTracerFactory::Register();

  std::string input = CreateMinimalBmffAsset();
  NonRandomAccessReader source(input);
  std::string output;
  riegeli::StringWriter destination(&output);

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test" } } }
          )pb"),
          &source, &destination),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("source does not support random access")));

  auto tracer =
      tracer_factory->GetTestTracer(credentio_tracing::kTracerBmffWriter);
  ASSERT_NE(tracer, nullptr);
  auto write_span = tracer->GetSpan(credentio_tracing::kSpanWrite);
  ASSERT_NE(write_span, nullptr);
  EXPECT_TRUE(write_span->ended());
  EXPECT_THAT(write_span->status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("source does not support random access")));
}

TEST_F(
    BmffWriterTest,
    InPlaceWriteFailsAndRecordsErrorSpanWhenAssetDoesNotSupportRandomAccess) {
  auto tracer_factory = credentio_tracing::TestTracerFactory::Register();

  std::string asset_bytes = CreateMinimalBmffAsset();
  NonRandomAccessWriter asset(&asset_bytes);

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test" } } }
          )pb"),
          &asset),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("asset does not support random access")));

  auto tracer =
      tracer_factory->GetTestTracer(credentio_tracing::kTracerBmffWriter);
  ASSERT_NE(tracer, nullptr);
  auto write_span = tracer->GetSpan(credentio_tracing::kSpanWrite);
  ASSERT_NE(write_span, nullptr);
  EXPECT_TRUE(write_span->ended());
  EXPECT_THAT(write_span->status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("asset does not support random access")));
}

TEST_F(BmffWriterTest,
       InPlaceWriteFailsAndRecordsErrorSpanWhenAssetDoesNotSupportReadMode) {
  auto tracer_factory = credentio_tracing::TestTracerFactory::Register();

  std::string asset_bytes = CreateMinimalBmffAsset();
  NonReadModeWriter asset(&asset_bytes);

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test" } } }
          )pb"),
          &asset),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("asset does not support read mode")));

  auto tracer =
      tracer_factory->GetTestTracer(credentio_tracing::kTracerBmffWriter);
  ASSERT_NE(tracer, nullptr);
  auto write_span = tracer->GetSpan(credentio_tracing::kSpanWrite);
  ASSERT_NE(write_span, nullptr);
  EXPECT_TRUE(write_span->ended());
  EXPECT_THAT(write_span->status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("asset does not support read mode")));
}

TEST_F(BmffWriterTest,
       InPlaceWriteFailsAndRecordsErrorSpanWhenMaxBytesToShiftIsNegative) {
  auto tracer_factory = credentio_tracing::TestTracerFactory::Register();

  std::string asset_bytes = CreateMinimalBmffAsset();
  riegeli::StringWriter asset(
      &asset_bytes, riegeli::StringWriterBase::Options().set_append(true));

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test" } } }
            options { max_bytes_to_shift: -1 }
          )pb"),
          &asset),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("max_bytes_to_shift must be non-negative")));

  auto tracer =
      tracer_factory->GetTestTracer(credentio_tracing::kTracerBmffWriter);
  ASSERT_NE(tracer, nullptr);
  auto write_span = tracer->GetSpan(credentio_tracing::kSpanWrite);
  ASSERT_NE(write_span, nullptr);
  EXPECT_TRUE(write_span->ended());
  EXPECT_THAT(write_span->status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("max_bytes_to_shift must be non-negative")));
}

TEST_F(BmffWriterTest, WriteFailsAndRecordsErrorSpanWhenSourceNotAtStart) {
  std::shared_ptr<credentio_tracing::TestTracerFactory> tracer_factory =
      credentio_tracing::TestTracerFactory::Register();

  std::string input = CreateMinimalBmffAsset();
  riegeli::StringReader source(input);
  ASSERT_TRUE(source.Seek(4));

  std::string output;
  riegeli::StringWriter destination(&output);

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test" } } }
          )pb"),
          &source, &destination),
      StatusIs(
          absl::StatusCode::kInvalidArgument,
          HasSubstr("source must be positioned at the start of the file")));

  EXPECT_TRUE(VerifyWriteInternalErrorSpans(
      *tracer_factory, absl::StatusCode::kInvalidArgument,
      "source must be positioned at the start of the file"));
}

TEST_F(BmffWriterTest,
       WriteFailsAndRecordsErrorSpanWhenHardBindingIsNotBmffBasedHash) {
  std::shared_ptr<credentio_tracing::TestTracerFactory> tracer_factory =
      credentio_tracing::TestTracerFactory::Register();

  std::string input = CreateMinimalBmffAsset();
  riegeli::StringReader source(input);
  std::string output;
  riegeli::StringWriter destination(&output);

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test" } } }
            hard_binding { data_hash {} }
          )pb"),
          &source, &destination),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("request `hard_binding` must be a `bmff_based_hash` "
                         "assertion")));

  EXPECT_TRUE(VerifyWriteInternalErrorSpans(
      *tracer_factory, absl::StatusCode::kInvalidArgument,
      "request `hard_binding` must be a `bmff_based_hash` assertion"));
}

TEST_F(BmffWriterTest,
       WriteFailsAndRecordsErrorSpanWhenInsertionPointCannotBeLocated) {
  std::shared_ptr<credentio_tracing::TestTracerFactory> tracer_factory =
      credentio_tracing::TestTracerFactory::Register();

  std::string input = Box("ftyp", "mp420000");
  riegeli::StringReader source(input);
  std::string output;
  riegeli::StringWriter destination(&output);

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test" } } }
          )pb"),
          &source, &destination),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("no mdat/moov box found; locating manifest insertion "
                         "point")));

  EXPECT_TRUE(VerifyWriteInternalErrorSpans(
      *tracer_factory, absl::StatusCode::kInvalidArgument,
      "no mdat/moov box found; locating manifest insertion point"));
}

TEST_F(BmffWriterTest,
       WritePreservesAlreadyExistsErrorWithoutInsertionPointSuffix) {
  std::string input = absl::StrCat(
      Box("ftyp", "mp420000"), C2paUuidBox("manifest"), Box("mdat", "payload"));
  riegeli::StringReader source(input);
  std::string output;
  riegeli::StringWriter destination(&output);

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test" } } }
          )pb"),
          &source, &destination),
      StatusIs(absl::StatusCode::kAlreadyExists,
               AllOf(HasSubstr("C2PA chunk already exists"),
                     Not(HasSubstr("locating manifest insertion point")))));
}

TEST_F(BmffWriterTest,
       WritePreservesMoovSubBoxErrorWithoutInsertionPointSuffix) {
  std::string input =
      absl::StrCat(Box("ftyp", "mp420000"),
                   Box("moov", BadBox("trak", "ijkl", /*data_size=*/100)),
                   Box("mdat", "payload"));
  riegeli::StringReader source(input);
  std::string output;
  riegeli::StringWriter destination(&output);

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test" } } }
          )pb"),
          &source, &destination),
      StatusIs(absl::StatusCode::kDataLoss,
               AllOf(HasSubstr("sub-box extends beyond the parent"),
                     Not(HasSubstr("locating manifest insertion point")))));
}

TEST_F(BmffWriterTest,
       WriteAnnotatesTopLevelErrorBeforeMdatOrMoovAsLocatingInsertionPoint) {
  std::string input = "1234ftyp_test_data";
  riegeli::StringReader source(input);
  std::string output;
  riegeli::StringWriter destination(&output);

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test" } } }
          )pb"),
          &source, &destination),
      StatusIs(absl::StatusCode::kDataLoss,
               AllOf(HasSubstr("truncated BMFF box"),
                     HasSubstr("locating manifest insertion point"))));
}

TEST_F(BmffWriterTest,
       WriteFailsAndRecordsErrorSpanWhenExclusionProcessorFails) {
  std::shared_ptr<credentio_tracing::TestTracerFactory> tracer_factory =
      credentio_tracing::TestTracerFactory::Register();

  BmffWriter writer(
      generator_.get(),
      BmffWriter::Options{
          .exclusion_processor = [](riegeli::Reader&,
                                    GenerateManifestStoreRequest&) {
            return absl::UnavailableError("exclusion processor failed");
          },
      });

  std::string input = CreateMinimalBmffAsset();
  riegeli::StringReader source(input);
  std::string output;
  riegeli::StringWriter destination(&output);

  EXPECT_THAT(
      writer.Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions { created { action_metadata { description: "test" } } }
          )pb"),
          &source, &destination),
      StatusIs(absl::StatusCode::kUnavailable,
               HasSubstr("exclusion processor failed")));

  EXPECT_TRUE(VerifyWriteInternalErrorSpans(*tracer_factory,
                                            absl::StatusCode::kUnavailable,
                                            "exclusion processor failed"));
}

TEST_F(BmffWriterTest,
       WriteFailsAndRecordsErrorSpanWhenClientSuppliedHardBindingLacksSpace) {
  std::shared_ptr<credentio_tracing::TestTracerFactory> tracer_factory =
      credentio_tracing::TestTracerFactory::Register();

  std::string input = CreateMinimalBmffAsset();
  riegeli::StringReader source(input);
  std::string output;
  riegeli::StringWriter destination(&output);

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions {
              created { action_metadata { description: "client hard binding" } }
            }
            hard_binding {
              bmff_based_hash {
                alg: "sha256"
                hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                exclusions { xpath: "/ftyp" }
                exclusions { xpath: "/uuid" }
                exclusions { xpath: "/mfra" }
                exclusions { xpath: "/free" }
              }
            }
          )pb"),
          &source, &destination),
      StatusIs(absl::StatusCode::kResourceExhausted,
               HasSubstr("not enough space to embed C2PA manifest")));

  EXPECT_TRUE(VerifyWriteInternalErrorSpans(
      *tracer_factory, absl::StatusCode::kResourceExhausted,
      "not enough space to embed C2PA manifest"));
}

// Verifies the span hierarchy and attributes recorded when writing with a
// client-supplied `bmff_based_hash` hard binding.
void VerifyClientSuppliedHardBindingSpanTree(
    const credentio_tracing::TestTracerFactory& tracer_factory) {
  std::shared_ptr<credentio_tracing::TestTracer> writer_tracer =
      tracer_factory.GetTestTracer(credentio_tracing::kTracerBmffWriter);
  ASSERT_NE(writer_tracer, nullptr);
  std::shared_ptr<credentio_tracing::TestRecordedSpan> write_span =
      writer_tracer->GetSpan(credentio_tracing::kSpanWrite);
  ASSERT_NE(write_span, nullptr);
  EXPECT_TRUE(write_span->is_root());
  EXPECT_TRUE(write_span->ended());
  EXPECT_THAT(write_span->status(), IsOk());

  std::shared_ptr<credentio_tracing::TestRecordedSpan> write_internal =
      writer_tracer->GetSpan(credentio_tracing::kSpanWriteInternal);
  ASSERT_NE(write_internal, nullptr);
  EXPECT_TRUE(write_internal->ended());
  EXPECT_THAT(write_internal->status(), IsOk());

  std::shared_ptr<credentio_tracing::TestTracer> byte_instruction_tracer =
      tracer_factory.GetTestTracer(credentio_tracing::kTracerByteInstruction);
  ASSERT_NE(byte_instruction_tracer, nullptr);
  std::shared_ptr<credentio_tracing::TestRecordedSpan> apply_bytes =
      byte_instruction_tracer->GetSpan(
          credentio_tracing::kSpanApplyByteInstructions);
  ASSERT_NE(apply_bytes, nullptr);
  EXPECT_THAT(tracer_factory.GetChildSpans(*write_span),
              UnorderedElementsAre(write_internal, apply_bytes));
  EXPECT_TRUE(
      write_internal->GetAttribute(credentio_tracing::kAttrInputAssetSize)
          .has_value());
  EXPECT_TRUE(apply_bytes->GetAttribute(credentio_tracing::kAttrInputAssetSize)
                  .has_value());
  EXPECT_TRUE(apply_bytes->GetAttribute(credentio_tracing::kAttrBytesWritten)
                  .has_value());
  EXPECT_TRUE(apply_bytes->GetAttribute(credentio_tracing::kAttrOutputAssetSize)
                  .has_value());

  std::shared_ptr<credentio_tracing::TestTracer> generator_tracer =
      tracer_factory.GetTestTracer(
          credentio_tracing::kTracerManifestStoreGenerator);
  ASSERT_NE(generator_tracer, nullptr);
  std::shared_ptr<credentio_tracing::TestRecordedSpan> generate_span =
      generator_tracer->GetSpan(credentio_tracing::kSpanGenerateManifestStore);
  ASSERT_NE(generate_span, nullptr);
  EXPECT_THAT(tracer_factory.GetChildSpans(*write_internal),
              UnorderedElementsAre(generate_span));
  EXPECT_TRUE(
      generate_span->GetAttribute(credentio_tracing::kAttrManifestStoreSize)
          .has_value());
  EXPECT_THAT(
      tracer_factory.GetChildSpans(*generate_span),
      UnorderedElementsAre(SpanNamed(credentio_tracing::kSpanSign),
                           SpanNamed(credentio_tracing::kSpanCreateTimestamp)));
}

TEST_F(BmffWriterTest,
       TracingSpansRecordedForWriteWithClientSuppliedHardBinding) {
  std::shared_ptr<credentio_tracing::TestTracerFactory> tracer_factory =
      credentio_tracing::TestTracerFactory::Register();

  std::string input = absl::StrCat(Box("ftyp", "mp420000"),
                                   Box("free", std::string(32768, '\0')),
                                   Box("mdat", "payload"));
  riegeli::StringReader source(input);
  std::string output;
  riegeli::StringWriter destination(&output);

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions {
              created { action_metadata { description: "client hard binding" } }
            }
            hard_binding {
              bmff_based_hash {
                alg: "sha256"
                hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                exclusions { xpath: "/ftyp" }
                exclusions { xpath: "/uuid" }
                exclusions { xpath: "/mfra" }
                exclusions { xpath: "/free" }
              }
            }
          )pb"),
          &source, &destination),
      IsOk());

  VerifyClientSuppliedHardBindingSpanTree(*tracer_factory);
}

TEST_F(BmffWriterTest,
       TracingSpansRecordedForInPlaceWriteWithClientSuppliedHardBinding) {
  std::shared_ptr<credentio_tracing::TestTracerFactory> tracer_factory =
      credentio_tracing::TestTracerFactory::Register();

  std::string asset_bytes = absl::StrCat(Box("ftyp", "mp420000"),
                                         Box("free", std::string(32768, '\0')),
                                         Box("mdat", "payload"));
  riegeli::StringWriter asset(
      &asset_bytes, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(asset.status());

  EXPECT_THAT(
      writer_->Write(
          ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
            actions {
              created {
                action_metadata { description: "in-place client hard binding" }
              }
            }
            hard_binding {
              bmff_based_hash {
                alg: "sha256"
                hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                exclusions { xpath: "/ftyp" }
                exclusions { xpath: "/uuid" }
                exclusions { xpath: "/mfra" }
                exclusions { xpath: "/free" }
              }
            }
          )pb"),
          &asset),
      IsOk());

  VerifyClientSuppliedHardBindingSpanTree(*tracer_factory);
}

TEST_F(BmffWriterTest, EarlyReturnEndsSpanBeforeInvokingCallback) {
  auto tracer_factory = credentio_tracing::TestTracerFactory::Register();

  std::string input = CreateMinimalBmffAsset();
  NonRandomAccessReader source(input);
  std::string output;
  riegeli::StringWriter destination(&output);

  bool callback_invoked = false;
  writer_->Write(
      ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
        actions { created { action_metadata { description: "test" } } }
      )pb"),
      &source, &destination, /*output_metadata=*/nullptr, AsyncContext(),
      [&](absl::Status status) {
        callback_invoked = true;
        EXPECT_THAT(status, StatusIs(absl::StatusCode::kInvalidArgument,
                                     HasSubstr("random access")));
        EXPECT_EQ(credentio_tracing::ThreadContext::GetCurrentSpan(), nullptr);
        std::shared_ptr<credentio_tracing::TestTracer> tracer =
            tracer_factory->GetTestTracer(credentio_tracing::kTracerBmffWriter);
        ASSERT_NE(tracer, nullptr);
        EXPECT_TRUE(VerifyEndedErrorSpan(*tracer, credentio_tracing::kSpanWrite,
                                         absl::StatusCode::kInvalidArgument,
                                         "random access"));
      });
  EXPECT_TRUE(callback_invoked);
}

TEST_F(BmffWriterTest, WriteInternalEarlyReturnEndsSpansBeforeCallback) {
  auto tracer_factory = credentio_tracing::TestTracerFactory::Register();

  std::string input = CreateMinimalBmffAsset();
  riegeli::StringReader source(input);
  ASSERT_TRUE(source.Seek(1));
  std::string output;
  riegeli::StringWriter destination(&output);

  bool callback_invoked = false;
  writer_->Write(
      ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
        actions { created { action_metadata { description: "test" } } }
      )pb"),
      &source, &destination, /*output_metadata=*/nullptr, AsyncContext(),
      [&](absl::Status status) {
        callback_invoked = true;
        EXPECT_EQ(credentio_tracing::ThreadContext::GetCurrentSpan(), nullptr);
        EXPECT_THAT(status, StatusIs(absl::StatusCode::kInvalidArgument,
                                     HasSubstr("start of the file")));
        EXPECT_TRUE(VerifyWriteInternalErrorSpans(
            *tracer_factory, absl::StatusCode::kInvalidArgument,
            "start of the file"));
      });
  EXPECT_TRUE(callback_invoked);
}

TEST_F(BmffWriterTest, InlineWriteRestoresThreadContextBeforeInvokingCallback) {
  auto tracer_factory = credentio_tracing::TestTracerFactory::Register();

  // Without an outer active span, inline completion restores ThreadContext to
  // nullptr before invoking the caller's callback.
  {
    std::string input = CreateMinimalBmffAsset();
    riegeli::StringReader source(input);
    std::string output;
    riegeli::StringWriter destination(&output);

    bool callback_invoked = false;
    writer_->Write(
        ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
          actions { created { action_metadata { description: "test" } } }
        )pb"),
        &source, &destination, /*output_metadata=*/nullptr, AsyncContext(),
        [&](absl::Status status) {
          callback_invoked = true;
          EXPECT_THAT(status, IsOk());
          EXPECT_EQ(credentio_tracing::ThreadContext::GetCurrentSpan(),
                    nullptr);
        });
    EXPECT_TRUE(callback_invoked);
    EXPECT_EQ(credentio_tracing::ThreadContext::GetCurrentSpan(), nullptr);
  }

  // With an outer active span, inline completion restores ThreadContext to the
  // outer span before invoking the caller's callback.
  {
    std::shared_ptr<credentio_tracing::Tracer> outer_tracer =
        tracer_factory->GetTracer("outer");
    credentio_tracing::ScopedSpan outer_scope(
        outer_tracer->StartSpan("outer_op"));
    credentio_tracing::Span* outer_span = outer_scope.get();
    ASSERT_NE(outer_span, nullptr);

    std::string input = CreateMinimalBmffAsset();
    riegeli::StringReader source(input);
    std::string output;
    riegeli::StringWriter destination(&output);

    bool callback_invoked = false;
    writer_->Write(
        ParseTextProtoOrDie<GenerateManifestStoreRequest>(R"pb(
          actions { created { action_metadata { description: "test" } } }
        )pb"),
        &source, &destination, /*output_metadata=*/nullptr, AsyncContext(),
        [&](absl::Status status) {
          callback_invoked = true;
          EXPECT_THAT(status, IsOk());
          EXPECT_EQ(credentio_tracing::ThreadContext::GetCurrentSpan(),
                    outer_span);
        });
    EXPECT_TRUE(callback_invoked);
    EXPECT_EQ(credentio_tracing::ThreadContext::GetCurrentSpan(), outer_span);
  }
  EXPECT_EQ(credentio_tracing::ThreadContext::GetCurrentSpan(), nullptr);
}
}  // namespace
}  // namespace credentio
