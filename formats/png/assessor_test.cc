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

#include "formats/png/assessor.h"

#include <memory>
#include <optional>
#include <string>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/str_cat.h"
#include "formats/core_media_type_assessor.h"
#include "formats/png/constants.h"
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

TEST(IsSupportedTest, FailureTooShort) {
  std::string image = "test";
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(PngAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  riegeli::StringReader<> truncated_header(kPngHeader.substr(0, 7));
  EXPECT_FALSE(PngAssessor().IsSupported(truncated_header));
  EXPECT_EQ(truncated_header.pos(), 0);
}

TEST(IsSupportedTest, FailureIncorrectHeader) {
  std::string image = "this_is_not_a_png";
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(PngAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, Succeeds) {
  std::string image = absl::StrCat(kPngHeader, "this_is_a_png");
  riegeli::StringReader<> input(image);
  EXPECT_TRUE(PngAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, SucceedsAtOffset2) {
  std::string image = absl::StrCat("ab", kPngHeader, "this_is_a_png");
  riegeli::StringReader<> input(image);

  // Invalid at 0
  EXPECT_FALSE(PngAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  // Valid at 2
  ASSERT_TRUE(input.Seek(2));
  EXPECT_TRUE(PngAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 2);
}

TEST(IsSupportedTest, FalseOnReaderFailure) {
  FailingReader failing_reader;
  EXPECT_FALSE(PngAssessor().IsSupported(failing_reader));

  riegeli::StringReader<> closed_reader(kPngHeader);
  closed_reader.Close();
  EXPECT_FALSE(PngAssessor().IsSupported(closed_reader));
}

TEST(GetFormatTypeTest, ReturnsPng) {
  EXPECT_EQ(PngAssessor().GetFormatType(), FormatType::kPng);
}

TEST(GetExtensionRegistryTest, RegistersPngExtension) {
  EXPECT_THAT(
      PngAssessor().GetExtensionRegistry(),
      ElementsAre(AllOf(
          Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                Eq("png")),
          Field(&MediaTypeProcessor::ExtensionRegistryEntry::default_media_type,
                Eq("image/png")),
          Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                    alternative_media_types,
                IsEmpty()))));
}

TEST(DetermineMediaTypeTest, ValidPngReturnsMediaTypeAndPreservesPos) {
  std::string image = absl::StrCat(kPngHeader, "payload");
  riegeli::StringReader<> input(image);
  EXPECT_THAT(PngAssessor().DetermineMediaType(input),
              Optional(Eq("image/png")));
  EXPECT_EQ(input.pos(), 0);
}

TEST(DetermineMediaTypeTest, EvaluatesFromNonZeroOffset) {
  std::string image = absl::StrCat("ab", kPngHeader, "payload");
  riegeli::StringReader<> input(image);

  EXPECT_EQ(PngAssessor().DetermineMediaType(input), std::nullopt);
  EXPECT_EQ(input.pos(), 0);

  ASSERT_TRUE(input.Seek(2));
  EXPECT_THAT(PngAssessor().DetermineMediaType(input),
              Optional(Eq("image/png")));
  EXPECT_EQ(input.pos(), 2);
}

TEST(DetermineMediaTypeTest, NonSeekableFragmentedStream) {
  std::string image = absl::StrCat(kPngHeader, "payload");
  StreamingFragmentedReader input(image);
  EXPECT_THAT(PngAssessor().DetermineMediaType(input),
              Optional(Eq("image/png")));
  EXPECT_EQ(input.pos(), 0);
}

TEST(DetermineMediaTypeTest, InvalidOrTruncatedHeaderReturnsNullopt) {
  std::string invalid_last_byte("\x89PNG\r\n\x1a\x00", 8);
  riegeli::StringReader<> invalid_input(invalid_last_byte);
  EXPECT_EQ(PngAssessor().DetermineMediaType(invalid_input), std::nullopt);
  EXPECT_EQ(invalid_input.pos(), 0);

  riegeli::StringReader<> truncated_input(kPngHeader.substr(0, 7));
  EXPECT_EQ(PngAssessor().DetermineMediaType(truncated_input), std::nullopt);
  EXPECT_EQ(truncated_input.pos(), 0);
}

TEST(CoreMediaTypeAssessorTest, ResolvesPngExtensionAssetAndFormatType) {
  std::unique_ptr<MediaTypeAssessor> assessor = CreateCoreMediaTypeAssessor();
  ASSERT_NE(assessor, nullptr);

  EXPECT_THAT(assessor->DetermineMediaType("icon.png"),
              Optional(Eq("image/png")));
  EXPECT_THAT(assessor->DetermineMediaType("ICON.PNG"),
              Optional(Eq("image/png")));
  EXPECT_EQ(assessor->DetermineFormatType("image/png"), FormatType::kPng);

  std::string image = absl::StrCat(kPngHeader, "payload");
  riegeli::StringReader<> asset(image);
  EXPECT_THAT(assessor->DetermineMediaType(asset),
              IsOkAndHolds(Optional(Eq("image/png"))));
  EXPECT_EQ(asset.pos(), 0);

  FailingReader failing_reader;
  EXPECT_THAT(
      assessor->DetermineMediaType(failing_reader),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("Simulated I/O")));
}

}  // namespace
}  // namespace credentio
