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

#include "formats/riff/assessor.h"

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

TEST(IsSupportedTest, FalseForTooFewBytes) {
  std::string image = "\xab";
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(RiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, FalseForTruncatedFormType) {
  std::string asset = "RIFF____WA";
  riegeli::StringReader<> input(asset);
  EXPECT_FALSE(RiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, FalseForInvalidBeginning) {
  std::string image = "this_is_not_a_riff";
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(RiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, FalseOnReaderFailure) {
  FailingReader failing_reader;
  EXPECT_FALSE(RiffAssessor().IsSupported(failing_reader));

  riegeli::StringReader<> closed_reader("RIFF____WEBP");
  closed_reader.Close();
  EXPECT_FALSE(RiffAssessor().IsSupported(closed_reader));
}

TEST(IsSupportedTest, TrueForWebpWavAndAvi) {
  {
    std::string webp = "RIFF____WEBP";
    riegeli::StringReader<> input(webp);
    EXPECT_TRUE(RiffAssessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string wav = "RIFF____WAVE";
    riegeli::StringReader<> input(wav);
    EXPECT_TRUE(RiffAssessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string avi = "RIFF____AVI ";
    riegeli::StringReader<> input(avi);
    EXPECT_TRUE(RiffAssessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }
}

TEST(IsSupportedTest, UnsupportedRiffFormTypeReturnsFalse) {
  std::string unknown_riff = "RIFF____UNKN";
  riegeli::StringReader<> input(unknown_riff);
  EXPECT_FALSE(RiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, ValidStartingBytesAtOffset2) {
  std::string image = "abRIFF____WAVE";
  riegeli::StringReader<> input(image);

  // Invalid at 0
  EXPECT_FALSE(RiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  // Valid at 2
  ASSERT_TRUE(input.Seek(2));
  EXPECT_TRUE(RiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 2);
}

TEST(GetFormatTypeTest, ReturnsRiff) {
  EXPECT_EQ(RiffAssessor().GetFormatType(), FormatType::kRiff);
}

TEST(GetExtensionRegistryTest, RegistersWebpWavAndAviExtensions) {
  EXPECT_THAT(
      RiffAssessor().GetExtensionRegistry(),
      ElementsAre(
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      Eq("webp")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      Eq("image/webp")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty())),
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      Eq("wav")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      Eq("audio/wav")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty())),
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      Eq("avi")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      Eq("video/x-msvideo")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty()))));
}

TEST(DetermineMediaTypeTest, DisambiguatesWebpWavAndAviAndPreservesPos) {
  {
    riegeli::StringReader<> webp("RIFF____WEBPpayload");
    EXPECT_THAT(RiffAssessor().DetermineMediaType(webp),
                Optional(Eq("image/webp")));
    EXPECT_EQ(webp.pos(), 0);
  }
  {
    riegeli::StringReader<> wav("RIFF____WAVEpayload");
    EXPECT_THAT(RiffAssessor().DetermineMediaType(wav),
                Optional(Eq("audio/wav")));
    EXPECT_EQ(wav.pos(), 0);
  }
  {
    riegeli::StringReader<> avi("RIFF____AVI payload");
    EXPECT_THAT(RiffAssessor().DetermineMediaType(avi),
                Optional(Eq("video/x-msvideo")));
    EXPECT_EQ(avi.pos(), 0);
  }
}

TEST(DetermineMediaTypeTest, EvaluatesFromNonZeroOffset) {
  riegeli::StringReader<> input("abRIFF____WEBPpayload");

  EXPECT_EQ(RiffAssessor().DetermineMediaType(input), std::nullopt);
  EXPECT_EQ(input.pos(), 0);

  ASSERT_TRUE(input.Seek(2));
  EXPECT_THAT(RiffAssessor().DetermineMediaType(input),
              Optional(Eq("image/webp")));
  EXPECT_EQ(input.pos(), 2);
}

TEST(DetermineMediaTypeTest, NonSeekableFragmentedStream) {
  StreamingFragmentedReader webp("RIFF____WEBPpayload");
  EXPECT_THAT(RiffAssessor().DetermineMediaType(webp),
              Optional(Eq("image/webp")));
  EXPECT_EQ(webp.pos(), 0);

  StreamingFragmentedReader wav("RIFF____WAVEpayload");
  EXPECT_THAT(RiffAssessor().DetermineMediaType(wav),
              Optional(Eq("audio/wav")));
  EXPECT_EQ(wav.pos(), 0);

  StreamingFragmentedReader avi("RIFF____AVI payload");
  EXPECT_THAT(RiffAssessor().DetermineMediaType(avi),
              Optional(Eq("video/x-msvideo")));
  EXPECT_EQ(avi.pos(), 0);
}

TEST(DetermineMediaTypeTest, UnsupportedFormOrNonRiffReturnsNullopt) {
  riegeli::StringReader<> unknown_form("RIFF____UNKN");
  EXPECT_EQ(RiffAssessor().DetermineMediaType(unknown_form), std::nullopt);
  EXPECT_EQ(unknown_form.pos(), 0);

  riegeli::StringReader<> avi_without_space("RIFF____AVIX");
  EXPECT_EQ(RiffAssessor().DetermineMediaType(avi_without_space), std::nullopt);
  EXPECT_EQ(avi_without_space.pos(), 0);

  riegeli::StringReader<> rifx("RIFX____WAVE");
  EXPECT_EQ(RiffAssessor().DetermineMediaType(rifx), std::nullopt);
  EXPECT_EQ(rifx.pos(), 0);
}

TEST(DetermineMediaTypeTest, TruncatedHeaderReturnsNullopt) {
  riegeli::StringReader<> input("RIFF____WAV");
  EXPECT_EQ(RiffAssessor().DetermineMediaType(input), std::nullopt);
  EXPECT_EQ(input.pos(), 0);
}

TEST(CoreMediaTypeAssessorTest, ResolvesRiffExtensionsAssetsAndFormatTypes) {
  std::unique_ptr<MediaTypeAssessor> assessor = CreateCoreMediaTypeAssessor();
  ASSERT_NE(assessor, nullptr);

  EXPECT_THAT(assessor->DetermineMediaType("photo.webp"),
              Optional(Eq("image/webp")));
  EXPECT_THAT(assessor->DetermineMediaType("AUDIO.WAV"),
              Optional(Eq("audio/wav")));
  EXPECT_THAT(assessor->DetermineMediaType("movie.avi"),
              Optional(Eq("video/x-msvideo")));

  EXPECT_EQ(assessor->DetermineFormatType("image/webp"), FormatType::kRiff);
  EXPECT_EQ(assessor->DetermineFormatType("audio/wav"), FormatType::kRiff);
  EXPECT_EQ(assessor->DetermineFormatType("video/x-msvideo"),
            FormatType::kRiff);

  riegeli::StringReader<> webp("RIFF____WEBP");
  EXPECT_THAT(assessor->DetermineMediaType(webp),
              IsOkAndHolds(Optional(Eq("image/webp"))));
  EXPECT_EQ(webp.pos(), 0);

  riegeli::StringReader<> wav("RIFF____WAVE");
  EXPECT_THAT(assessor->DetermineMediaType(wav),
              IsOkAndHolds(Optional(Eq("audio/wav"))));
  EXPECT_EQ(wav.pos(), 0);

  riegeli::StringReader<> avi("RIFF____AVI ");
  EXPECT_THAT(assessor->DetermineMediaType(avi),
              IsOkAndHolds(Optional(Eq("video/x-msvideo"))));
  EXPECT_EQ(avi.pos(), 0);

  FailingReader failing_reader;
  EXPECT_THAT(
      assessor->DetermineMediaType(failing_reader),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("Simulated I/O")));
}

}  // namespace
}  // namespace credentio
