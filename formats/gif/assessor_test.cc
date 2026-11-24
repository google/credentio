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

#include "formats/gif/assessor.h"

#include <memory>
#include <optional>
#include <string>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/string_view.h"
#include "formats/core_media_type_assessor.h"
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

  EXPECT_FALSE(GifAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  riegeli::StringReader<> truncated_header("GIF89");
  EXPECT_FALSE(GifAssessor().IsSupported(truncated_header));
  EXPECT_EQ(truncated_header.pos(), 0);
}

TEST(IsSupportedTest, FailureIncorrectHeader) {
  std::string image = "this_is_not_a_gif";
  riegeli::StringReader<> input(image);

  EXPECT_FALSE(GifAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, RejectsGif87aHeader) {
  std::string image = "GIF87athis_is_a_gif";
  riegeli::StringReader<> input(image);

  EXPECT_FALSE(GifAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, FalseOnReaderFailure) {
  FailingReader failing_reader;
  EXPECT_FALSE(GifAssessor().IsSupported(failing_reader));

  riegeli::StringReader<> closed_reader("GIF89athis_is_a_gif");
  closed_reader.Close();
  EXPECT_FALSE(GifAssessor().IsSupported(closed_reader));
}

TEST(IsSupportedTest, Succeeds) {
  std::string image = "GIF89athis_is_a_gif";
  riegeli::StringReader<> input(image);

  EXPECT_TRUE(GifAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, SucceedsAtOffset2) {
  std::string image = "abGIF89athis_is_a_gif";
  riegeli::StringReader<> input(image);

  // Invalid at 0
  EXPECT_FALSE(GifAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  // Valid at 2
  ASSERT_TRUE(input.Seek(2));
  EXPECT_TRUE(GifAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 2);
}

TEST(GetFormatTypeTest, ReturnsGif) {
  EXPECT_EQ(GifAssessor().GetFormatType(), FormatType::kGif);
}

TEST(GetExtensionRegistryTest, RegistersGifExtension) {
  EXPECT_THAT(
      GifAssessor().GetExtensionRegistry(),
      ElementsAre(AllOf(
          Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                Eq("gif")),
          Field(&MediaTypeProcessor::ExtensionRegistryEntry::default_media_type,
                Eq("image/gif")),
          Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                    alternative_media_types,
                IsEmpty()))));
}

TEST(DetermineMediaTypeTest, ValidGif89aReturnsMediaTypeAndPreservesPos) {
  riegeli::StringReader<> input("GIF89apayload");
  EXPECT_THAT(GifAssessor().DetermineMediaType(input),
              Optional(Eq("image/gif")));
  EXPECT_EQ(input.pos(), 0);
}

TEST(DetermineMediaTypeTest, RejectsGif87aAndInvalidHeader) {
  riegeli::StringReader<> gif87a("GIF87apayload");
  EXPECT_EQ(GifAssessor().DetermineMediaType(gif87a), std::nullopt);
  EXPECT_EQ(gif87a.pos(), 0);

  riegeli::StringReader<> invalid("notgifpayload");
  EXPECT_EQ(GifAssessor().DetermineMediaType(invalid), std::nullopt);
  EXPECT_EQ(invalid.pos(), 0);
}

TEST(DetermineMediaTypeTest, EvaluatesFromNonZeroOffset) {
  riegeli::StringReader<> input("abGIF89apayload");

  EXPECT_EQ(GifAssessor().DetermineMediaType(input), std::nullopt);
  EXPECT_EQ(input.pos(), 0);

  ASSERT_TRUE(input.Seek(2));
  EXPECT_THAT(GifAssessor().DetermineMediaType(input),
              Optional(Eq("image/gif")));
  EXPECT_EQ(input.pos(), 2);
}

TEST(DetermineMediaTypeTest, NonSeekableFragmentedStream) {
  StreamingFragmentedReader input("GIF89apayload");
  EXPECT_THAT(GifAssessor().DetermineMediaType(input),
              Optional(Eq("image/gif")));
  EXPECT_EQ(input.pos(), 0);
}

TEST(DetermineMediaTypeTest, TruncatedHeaderReturnsNullopt) {
  riegeli::StringReader<> input("GIF89");
  EXPECT_EQ(GifAssessor().DetermineMediaType(input), std::nullopt);
  EXPECT_EQ(input.pos(), 0);
}

TEST(CoreMediaTypeAssessorTest, ResolvesGifExtensionAssetAndFormatType) {
  std::unique_ptr<MediaTypeAssessor> assessor = CreateCoreMediaTypeAssessor();
  ASSERT_NE(assessor, nullptr);

  EXPECT_THAT(assessor->DetermineMediaType("anim.gif"),
              Optional(Eq("image/gif")));
  EXPECT_THAT(assessor->DetermineMediaType("ANIM.GIF"),
              Optional(Eq("image/gif")));
  EXPECT_EQ(assessor->DetermineFormatType("image/gif"), FormatType::kGif);

  riegeli::StringReader<> asset("GIF89apayload");
  EXPECT_THAT(assessor->DetermineMediaType(asset),
              IsOkAndHolds(Optional(Eq("image/gif"))));
  EXPECT_EQ(asset.pos(), 0);

  FailingReader failing_reader;
  EXPECT_THAT(
      assessor->DetermineMediaType(failing_reader),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("Simulated I/O")));
}

}  // namespace
}  // namespace credentio
