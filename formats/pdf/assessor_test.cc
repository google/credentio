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

#include "formats/pdf/assessor.h"

#include <memory>
#include <optional>
#include <string>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "formats/core_media_type_assessor.h"
#include "formats/pdf/constants.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "riegeli/bytes/string_reader.h"
#include "testing/test_readers.h"
#include "utils/format_type.h"
#include "utils/media_type_assessor.h"

namespace credentio {
namespace {

using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::AllOf;
using ::testing::ElementsAre;
using ::testing::Eq;
using ::testing::Field;
using ::testing::HasSubstr;
using ::testing::IsEmpty;
using ::testing::Optional;

TEST(IsSupportedTest, FalseForTooFewBytes) {
  std::string document = "\xab";
  riegeli::StringReader<> input(document);

  EXPECT_FALSE(PdfAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  riegeli::StringReader<> truncated_header("%PDF");
  EXPECT_FALSE(PdfAssessor().IsSupported(truncated_header));
  EXPECT_EQ(truncated_header.pos(), 0);
}

TEST(IsSupportedTest, FalseForIncorrectHeader) {
  std::string document = "not_a_pdf_file";
  riegeli::StringReader<> input(document);

  EXPECT_FALSE(PdfAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, FalseOnReaderFailure) {
  FailingReader failing_reader;
  EXPECT_FALSE(PdfAssessor().IsSupported(failing_reader));

  riegeli::StringReader<> closed_reader(kPdfFileHeader);
  closed_reader.Close();
  EXPECT_FALSE(PdfAssessor().IsSupported(closed_reader));
}

TEST(IsSupportedTest, ValidStartingBytes) {
  std::string document =
      absl::StrCat(kPdfFileHeader, "1.5", "this_is_a_pdf_file");
  riegeli::StringReader<> input(document);

  EXPECT_TRUE(PdfAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, ValidStartingBytesAtOffset2) {
  std::string document =
      absl::StrCat("\xab\xcd", kPdfFileHeader, "1.5", "this_is_a_pdf_file");
  riegeli::StringReader<> input(document);

  // Invalid at 0
  EXPECT_FALSE(PdfAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  // Valid at 2
  ASSERT_TRUE(input.Seek(2));
  EXPECT_TRUE(PdfAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 2);
}

TEST(GetFormatTypeTest, ReturnsPdf) {
  EXPECT_EQ(PdfAssessor().GetFormatType(), FormatType::kPdf);
}

TEST(GetExtensionRegistryTest, RegistersPdfExtension) {
  EXPECT_THAT(
      PdfAssessor().GetExtensionRegistry(),
      ElementsAre(AllOf(
          Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                Eq("pdf")),
          Field(&MediaTypeProcessor::ExtensionRegistryEntry::default_media_type,
                Eq("application/pdf")),
          Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                    alternative_media_types,
                IsEmpty()))));
}

TEST(DetermineMediaTypeTest, ValidPdfReturnsMediaTypeAndPreservesPos) {
  std::string document = absl::StrCat(kPdfFileHeader, "1.7\n");
  riegeli::StringReader<> input(document);
  EXPECT_THAT(PdfAssessor().DetermineMediaType(input),
              Optional(Eq("application/pdf")));
  EXPECT_EQ(input.pos(), 0);
}

TEST(DetermineMediaTypeTest, EvaluatesFromNonZeroOffset) {
  std::string document = absl::StrCat("ab", kPdfFileHeader, "1.7\n");
  riegeli::StringReader<> input(document);

  EXPECT_EQ(PdfAssessor().DetermineMediaType(input), std::nullopt);
  EXPECT_EQ(input.pos(), 0);

  ASSERT_TRUE(input.Seek(2));
  EXPECT_THAT(PdfAssessor().DetermineMediaType(input),
              Optional(Eq("application/pdf")));
  EXPECT_EQ(input.pos(), 2);
}

TEST(DetermineMediaTypeTest, NonSeekableFragmentedStream) {
  std::string document = absl::StrCat(kPdfFileHeader, "1.7\n");
  StreamingFragmentedReader input(document);
  EXPECT_THAT(PdfAssessor().DetermineMediaType(input),
              Optional(Eq("application/pdf")));
  EXPECT_EQ(input.pos(), 0);
}

TEST(DetermineMediaTypeTest, InvalidHeaderReturnsNullopt) {
  riegeli::StringReader<> input("%PDFX1.7");
  EXPECT_EQ(PdfAssessor().DetermineMediaType(input), std::nullopt);
  EXPECT_EQ(input.pos(), 0);
}

TEST(DetermineMediaTypeTest, TruncatedHeaderReturnsNullopt) {
  riegeli::StringReader<> input("%PDF");
  EXPECT_EQ(PdfAssessor().DetermineMediaType(input), std::nullopt);
  EXPECT_EQ(input.pos(), 0);
}

TEST(CoreMediaTypeAssessorTest, ResolvesPdfExtensionAssetAndFormatType) {
  std::unique_ptr<MediaTypeAssessor> assessor = CreateCoreMediaTypeAssessor();
  ASSERT_NE(assessor, nullptr);

  EXPECT_THAT(assessor->DetermineMediaType("doc.pdf"),
              Optional(Eq("application/pdf")));
  EXPECT_THAT(assessor->DetermineMediaType("DOC.PDF"),
              Optional(Eq("application/pdf")));
  EXPECT_EQ(assessor->DetermineFormatType("application/pdf"), FormatType::kPdf);

  std::string document = absl::StrCat(kPdfFileHeader, "1.7\n");
  riegeli::StringReader<> asset(document);
  EXPECT_THAT(assessor->DetermineMediaType(asset),
              IsOkAndHolds(Optional(Eq("application/pdf"))));
  EXPECT_EQ(asset.pos(), 0);

  FailingReader failing_reader;
  EXPECT_THAT(
      assessor->DetermineMediaType(failing_reader),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("Simulated I/O")));
}

}  // namespace
}  // namespace credentio
