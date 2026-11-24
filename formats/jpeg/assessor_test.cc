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

#include "formats/jpeg/assessor.h"

#include <memory>
#include <optional>
#include <string>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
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

TEST(IsSupportedTest, FalseForTooFewBytes) {
  riegeli::StringReader<> empty_input("");
  EXPECT_FALSE(JpegAssessor().IsSupported(empty_input));
  EXPECT_EQ(empty_input.pos(), 0);

  riegeli::StringReader<> two_byte_soi("\xff\xd8");
  EXPECT_FALSE(JpegAssessor().IsSupported(two_byte_soi));
  EXPECT_EQ(two_byte_soi.pos(), 0);

  std::string image = "ab\xff\xd8";
  riegeli::StringReader<> input(image);
  ASSERT_TRUE(input.Seek(2));
  EXPECT_FALSE(JpegAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 2);
}

TEST(IsSupportedTest, FalseForInvalidBeginning) {
  std::string image = "\xab\xcd\xef";
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(JpegAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  std::string invalid_third_byte("\xff\xd8\x00", 3);
  riegeli::StringReader<> invalid_marker(invalid_third_byte);
  EXPECT_FALSE(JpegAssessor().IsSupported(invalid_marker));
  EXPECT_EQ(invalid_marker.pos(), 0);
}

TEST(IsSupportedTest, ValidStartingBytes) {
  std::string image = "\xff\xd8\xff\xe0";
  riegeli::StringReader<> input(image);
  EXPECT_TRUE(JpegAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, ValidStartingBytesAtOffset2) {
  std::string image = "ab\xff\xd8\xff\xe0";
  riegeli::StringReader<> input(image);

  // Invalid at 0
  EXPECT_FALSE(JpegAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  // Valid at 2
  ASSERT_TRUE(input.Seek(2));
  EXPECT_TRUE(JpegAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 2);
}

TEST(IsSupportedTest, FalseOnReaderFailure) {
  FailingReader failing_reader;
  EXPECT_FALSE(JpegAssessor().IsSupported(failing_reader));

  riegeli::StringReader<> closed_reader("\xff\xd8\xff\xe0");
  closed_reader.Close();
  EXPECT_FALSE(JpegAssessor().IsSupported(closed_reader));
}

TEST(GetFormatTypeTest, ReturnsJpeg) {
  EXPECT_EQ(JpegAssessor().GetFormatType(), FormatType::kJpeg);
}

TEST(GetExtensionRegistryTest, RegistersJpegExtensions) {
  EXPECT_THAT(
      JpegAssessor().GetExtensionRegistry(),
      ElementsAre(
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      Eq("jpeg")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      Eq("image/jpeg")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty())),
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      Eq("jpg")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      Eq("image/jpeg")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty()))));
}

TEST(DetermineMediaTypeTest, ValidJpegReturnsMediaTypeAndPreservesPos) {
  riegeli::StringReader<> input("\xff\xd8\xff\xe0payload");
  EXPECT_THAT(JpegAssessor().DetermineMediaType(input),
              Optional(Eq("image/jpeg")));
  EXPECT_EQ(input.pos(), 0);
}

TEST(DetermineMediaTypeTest, EvaluatesFromNonZeroOffset) {
  riegeli::StringReader<> input("ab\xff\xd8\xff\xdb");

  EXPECT_EQ(JpegAssessor().DetermineMediaType(input), std::nullopt);
  EXPECT_EQ(input.pos(), 0);

  ASSERT_TRUE(input.Seek(2));
  EXPECT_THAT(JpegAssessor().DetermineMediaType(input),
              Optional(Eq("image/jpeg")));
  EXPECT_EQ(input.pos(), 2);
}

TEST(DetermineMediaTypeTest, NonSeekableFragmentedStream) {
  StreamingFragmentedReader input("\xff\xd8\xff\xe1payload");
  EXPECT_THAT(JpegAssessor().DetermineMediaType(input),
              Optional(Eq("image/jpeg")));
  EXPECT_EQ(input.pos(), 0);
}

TEST(DetermineMediaTypeTest, InvalidOrTruncatedHeaderReturnsNullopt) {
  std::string invalid_third_byte("\xff\xd8\x00\xe0", 4);
  riegeli::StringReader<> invalid_input(invalid_third_byte);
  EXPECT_EQ(JpegAssessor().DetermineMediaType(invalid_input), std::nullopt);
  EXPECT_EQ(invalid_input.pos(), 0);

  riegeli::StringReader<> truncated_input("\xff\xd8");
  EXPECT_EQ(JpegAssessor().DetermineMediaType(truncated_input), std::nullopt);
  EXPECT_EQ(truncated_input.pos(), 0);
}

TEST(CoreMediaTypeAssessorTest, ResolvesJpegExtensionAssetAndFormatType) {
  std::unique_ptr<MediaTypeAssessor> assessor = CreateCoreMediaTypeAssessor();
  ASSERT_NE(assessor, nullptr);

  EXPECT_THAT(assessor->DetermineMediaType("photo.jpeg"),
              Optional(Eq("image/jpeg")));
  EXPECT_THAT(assessor->DetermineMediaType("PHOTO.JPG"),
              Optional(Eq("image/jpeg")));
  EXPECT_EQ(assessor->DetermineFormatType("image/jpeg"), FormatType::kJpeg);

  riegeli::StringReader<> asset("\xff\xd8\xff\xe0\x00\x10JFIF");
  EXPECT_THAT(assessor->DetermineMediaType(asset),
              IsOkAndHolds(Optional(Eq("image/jpeg"))));
  EXPECT_EQ(asset.pos(), 0);

  FailingReader failing_reader;
  EXPECT_THAT(
      assessor->DetermineMediaType(failing_reader),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("Simulated I/O")));
}

}  // namespace
}  // namespace credentio
