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

#include "formats/id3/assessor.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "formats/core_media_type_assessor.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "riegeli/bytes/reader.h"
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

// Reader that serves an initial prefix and then fails on subsequent pulls.
class PrefixThenFailReader : public riegeli::Reader {
 public:
  explicit PrefixThenFailReader(std::string prefix)
      : prefix_(std::move(prefix)) {
    set_buffer(prefix_.data(), prefix_.size());
    move_limit_pos(prefix_.size());
  }

 protected:
  bool PullSlow(size_t min_length, size_t recommended_length) override {
    return Fail(absl::InternalError("Simulated mid-stream I/O failure"));
  }

 private:
  std::string prefix_;
};

std::string MakeId3v2Tag(uint8_t major_version, uint8_t flags,
                         absl::string_view body) {
  const uint32_t size = static_cast<uint32_t>(body.size());
  std::string out;
  out.reserve(10 + body.size() + ((flags & 0x10) != 0 ? 10 : 0));
  out.append("ID3", 3);
  out.push_back(static_cast<char>(major_version));
  out.push_back('\x00');
  out.push_back(static_cast<char>(flags));
  out.push_back(static_cast<char>((size >> 21) & 0x7F));
  out.push_back(static_cast<char>((size >> 14) & 0x7F));
  out.push_back(static_cast<char>((size >> 7) & 0x7F));
  out.push_back(static_cast<char>(size & 0x7F));
  out.append(body.data(), body.size());
  if (major_version == 4 && (flags & 0x10) != 0) {
    out.append("3DI\x04\x00\x00\x00\x00\x00\x00", 10);
  }
  return out;
}

TEST(IsSupportedTest, TooFewBytes) {
  std::string audio = "\xFF";
  riegeli::StringReader<> input(audio);

  EXPECT_FALSE(Id3Assessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, FalseForInvalidBeginning) {
  std::string audio = "this_is_not_a_mp3";
  riegeli::StringReader<> input(audio);

  EXPECT_FALSE(Id3Assessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, FalseOnReaderFailure) {
  FailingReader failing_reader;
  EXPECT_FALSE(Id3Assessor().IsSupported(failing_reader));

  PrefixThenFailReader mid_header_fail(MakeId3v2Tag(4, 0, "TAG!").substr(0, 6));
  EXPECT_FALSE(Id3Assessor().IsSupported(mid_header_fail));

  std::string audio("fLaC\x00\x00\x00\x22", 8);
  riegeli::StringReader<> closed_reader(audio);
  closed_reader.Close();
  EXPECT_FALSE(Id3Assessor().IsSupported(closed_reader));
}

TEST(IsSupportedTest, ValidId3v23Header) {
  std::string audio = MakeId3v2Tag(3, 0, "TAG!");
  riegeli::StringReader<> input(audio);

  EXPECT_TRUE(Id3Assessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, ValidId3v24Header) {
  std::string audio = MakeId3v2Tag(4, 0, "TAG!");
  riegeli::StringReader<> input(audio);

  EXPECT_TRUE(Id3Assessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, ValidMp3MpegFrameHeaders) {
  for (absl::string_view sync : {absl::string_view("\xFF\xFB\x90\x64", 4),
                                 absl::string_view("\xFF\xFA\x90\x64", 4),
                                 absl::string_view("\xFF\xF3\xC8\xC4", 4),
                                 absl::string_view("\xFF\xF2\xC8\xC4", 4),
                                 absl::string_view("\xFF\xE3\x40\x00", 4)}) {
    riegeli::StringReader<> input(sync);
    EXPECT_TRUE(Id3Assessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }

  // Rejects ADTS AAC (Layer 00) and reserved MPEG version (01).
  {
    riegeli::StringReader<> adts(absl::string_view("\xFF\xF1\x50\x80", 4));
    EXPECT_FALSE(Id3Assessor().IsSupported(adts));
  }
  {
    riegeli::StringReader<> reserved_mpeg(
        absl::string_view("\xFF\xEA\x00\x00", 4));
    EXPECT_FALSE(Id3Assessor().IsSupported(reserved_mpeg));
  }
}

TEST(IsSupportedTest, ValidFlacHeader) {
  std::string audio("fLaC\x00\x00\x00\x22", 8);
  riegeli::StringReader<> input(audio);

  EXPECT_TRUE(Id3Assessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, SupportsId3PrependedMp3AndFlac) {
  {
    std::string id3_mp3 =
        absl::StrCat(MakeId3v2Tag(3, 0, "TAG!"), "\xFF\xFB\x90\x64");
    riegeli::StringReader<> input(id3_mp3);
    EXPECT_TRUE(Id3Assessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string id3_flac =
        absl::StrCat(MakeId3v2Tag(3, 0, "TAG!"),
                     absl::string_view("fLaC\x00\x00\x00\x22", 8));
    riegeli::StringReader<> input(id3_flac);
    EXPECT_TRUE(Id3Assessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string id3_footer_flac =
        absl::StrCat(MakeId3v2Tag(4, 0x10, "TAG!"),
                     absl::string_view("fLaC\x00\x00\x00\x22", 8));
    riegeli::StringReader<> input(id3_footer_flac);
    EXPECT_TRUE(Id3Assessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }
}

TEST(IsSupportedTest, SupportsLargeId3TagViaSeekAndRestoresPosition) {
  {
    std::string large_id3_flac =
        absl::StrCat("ab", MakeId3v2Tag(4, 0, std::string(8192, 'A')),
                     absl::string_view("fLaC\x00\x00\x00\x22", 8));
    riegeli::StringReader<> input(large_id3_flac);
    ASSERT_TRUE(input.Seek(2));
    EXPECT_TRUE(Id3Assessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 2);
  }
  {
    std::string large_id3_mp3 = absl::StrCat(
        MakeId3v2Tag(4, 0, std::string(8192, 'A')), "\xFF\xFB\x90\x64");
    riegeli::StringReader<> input(large_id3_mp3);
    EXPECT_TRUE(Id3Assessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }
}

TEST(IsSupportedTest, RejectsInvalidId3Headers) {
  {
    riegeli::StringReader<> text_id3("ID3 tag description text");
    EXPECT_FALSE(Id3Assessor().IsSupported(text_id3));
  }
  {
    riegeli::StringReader<> bad_synchsafe(
        absl::string_view("ID3\x03\x00\x00\x80\x00\x00\x01", 10));
    EXPECT_FALSE(Id3Assessor().IsSupported(bad_synchsafe));
  }
}

TEST(IsSupportedTest, ValidStartingBytesAtOffset2) {
  std::string audio = "ab\xFF\xF3\xFF\xFF\xFF\xFF\xFF\xFF";
  riegeli::StringReader<> input(audio);

  // Invalid at 0
  EXPECT_FALSE(Id3Assessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  // Valid at 2
  ASSERT_TRUE(input.Seek(2));
  EXPECT_TRUE(Id3Assessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 2);
}

TEST(GetFormatTypeTest, ReturnsId3) {
  EXPECT_EQ(Id3Assessor().GetFormatType(), FormatType::kId3);
}

TEST(GetExtensionRegistryTest, RegistersMp3AndFlacExtensions) {
  EXPECT_THAT(
      Id3Assessor().GetExtensionRegistry(),
      ElementsAre(
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      Eq("mp3")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      Eq("audio/mpeg")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty())),
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      Eq("flac")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      Eq("audio/flac")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty()))));
}

TEST(DetermineMediaTypeTest, RawFlacAndMp3HeadersReturnExactMediaTypes) {
  riegeli::StringReader<> flac(absl::string_view("fLaC\x00\x00\x00\x22", 8));
  EXPECT_THAT(Id3Assessor().DetermineMediaType(flac),
              Optional(Eq("audio/flac")));
  EXPECT_EQ(flac.pos(), 0);

  for (absl::string_view sync : {absl::string_view("\xFF\xFB\x90\x64", 4),
                                 absl::string_view("\xFF\xFA\x90\x64", 4),
                                 absl::string_view("\xFF\xF3\xC8\xC4", 4),
                                 absl::string_view("\xFF\xF2\xC8\xC4", 4),
                                 absl::string_view("\xFF\xE3\x40\x00", 4)}) {
    riegeli::StringReader<> mp3(sync);
    EXPECT_THAT(Id3Assessor().DetermineMediaType(mp3),
                Optional(Eq("audio/mpeg")));
    EXPECT_EQ(mp3.pos(), 0);
  }
}

TEST(DetermineMediaTypeTest, DisambiguatesId3PrependedMp3AndFlac) {
  {
    std::string id3_mp3 =
        absl::StrCat(MakeId3v2Tag(3, 0, "TAG!"), "\xFF\xFB\x90\x64");
    riegeli::StringReader<> input(id3_mp3);
    EXPECT_THAT(Id3Assessor().DetermineMediaType(input),
                Optional(Eq("audio/mpeg")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string id3_flac =
        absl::StrCat(MakeId3v2Tag(3, 0, "TAG!"),
                     absl::string_view("fLaC\x00\x00\x00\x22", 8));
    riegeli::StringReader<> input(id3_flac);
    EXPECT_THAT(Id3Assessor().DetermineMediaType(input),
                Optional(Eq("audio/flac")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string id3v24_footer_flac =
        absl::StrCat(MakeId3v2Tag(4, 0x10, "TAG!"),
                     absl::string_view("fLaC\x00\x00\x00\x22", 8));
    riegeli::StringReader<> input(id3v24_footer_flac);
    EXPECT_THAT(Id3Assessor().DetermineMediaType(input),
                Optional(Eq("audio/flac")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    // Tag-only or truncated post-ID3 payload defaults to audio/mpeg.
    std::string tag_only = MakeId3v2Tag(4, 0, "TAG!");
    riegeli::StringReader<> input(tag_only);
    EXPECT_THAT(Id3Assessor().DetermineMediaType(input),
                Optional(Eq("audio/mpeg")));
    EXPECT_EQ(input.pos(), 0);
  }
}

TEST(DetermineMediaTypeTest, DisambiguatesLargeId3TagViaSeekAndRestoresPos) {
  {
    std::string large_id3_flac =
        absl::StrCat("ab", MakeId3v2Tag(4, 0, std::string(8192, 'A')),
                     absl::string_view("fLaC\x00\x00\x00\x22", 8));
    riegeli::StringReader<> input(large_id3_flac);
    ASSERT_TRUE(input.Seek(2));
    EXPECT_THAT(Id3Assessor().DetermineMediaType(input),
                Optional(Eq("audio/flac")));
    EXPECT_EQ(input.pos(), 2);
  }
  {
    std::string large_id3_mp3 =
        absl::StrCat("ab", MakeId3v2Tag(4, 0x10, std::string(8192, 'A')),
                     "\xFF\xFB\x90\x64");
    riegeli::StringReader<> input(large_id3_mp3);
    ASSERT_TRUE(input.Seek(2));
    EXPECT_THAT(Id3Assessor().DetermineMediaType(input),
                Optional(Eq("audio/mpeg")));
    EXPECT_EQ(input.pos(), 2);
  }
  {
    // Large ID3v2 tag whose declared payload extends past EOF defaults to MP3.
    std::string truncated_large_id3 =
        MakeId3v2Tag(4, 0, std::string(8192, 'A')).substr(0, 64);
    riegeli::StringReader<> input(truncated_large_id3);
    EXPECT_THAT(Id3Assessor().DetermineMediaType(input),
                Optional(Eq("audio/mpeg")));
    EXPECT_EQ(input.pos(), 0);
  }
}

TEST(DetermineMediaTypeTest, NonSeekableFragmentedStream) {
  std::string small_id3_flac = absl::StrCat(
      MakeId3v2Tag(4, 0, "TAG!"), absl::string_view("fLaC\x00\x00\x00\x22", 8));
  StreamingFragmentedReader in_window_flac(small_id3_flac);
  EXPECT_THAT(Id3Assessor().DetermineMediaType(in_window_flac),
              Optional(Eq("audio/flac")));
  EXPECT_EQ(in_window_flac.pos(), 0);

  std::string small_id3_mp3 =
      absl::StrCat(MakeId3v2Tag(3, 0, "TAG!"), "\xFF\xFB\x90\x64");
  StreamingFragmentedReader in_window_mp3(small_id3_mp3);
  EXPECT_THAT(Id3Assessor().DetermineMediaType(in_window_mp3),
              Optional(Eq("audio/mpeg")));
  EXPECT_EQ(in_window_mp3.pos(), 0);

  std::string large_id3_flac =
      absl::StrCat(MakeId3v2Tag(4, 0, std::string(8192, 'A')),
                   absl::string_view("fLaC\x00\x00\x00\x22", 8));
  StreamingFragmentedReader out_of_window(large_id3_flac);
  EXPECT_THAT(Id3Assessor().DetermineMediaType(out_of_window),
              Optional(Eq("audio/mpeg")));
  EXPECT_EQ(out_of_window.pos(), 0);
}

TEST(DetermineMediaTypeTest, TruncatedAndInvalidId3Headers) {
  // 6-byte truncated ID3 header (< 10 bytes).
  riegeli::StringReader<> truncated_id3(
      absl::string_view("ID3\x04\x00\x00", 6));
  EXPECT_EQ(Id3Assessor().DetermineMediaType(truncated_id3), std::nullopt);
  EXPECT_EQ(truncated_id3.pos(), 0);

  // Unsupported ID3v2.2 version.
  riegeli::StringReader<> id3v22(
      absl::string_view("ID3\x02\x00\x00\x00\x00\x00\x04TAG!", 14));
  EXPECT_EQ(Id3Assessor().DetermineMediaType(id3v22), std::nullopt);
  EXPECT_EQ(id3v22.pos(), 0);

  // Invalid synchsafe MSB set in tag size.
  riegeli::StringReader<> bad_synchsafe(
      absl::string_view("ID3\x04\x00\x00\x00\x80\x00\x00", 10));
  EXPECT_EQ(Id3Assessor().DetermineMediaType(bad_synchsafe), std::nullopt);
  EXPECT_EQ(bad_synchsafe.pos(), 0);
}

TEST(CoreMediaTypeAssessorTest, ResolvesId3AndFlacExtensionsAssetsAndFormats) {
  std::unique_ptr<MediaTypeAssessor> assessor = CreateCoreMediaTypeAssessor();
  ASSERT_NE(assessor, nullptr);

  EXPECT_THAT(assessor->DetermineMediaType("song.mp3"),
              Optional(Eq("audio/mpeg")));
  EXPECT_THAT(assessor->DetermineMediaType("SONG.MP3"),
              Optional(Eq("audio/mpeg")));
  EXPECT_THAT(assessor->DetermineMediaType("track.flac"),
              Optional(Eq("audio/flac")));
  EXPECT_THAT(assessor->DetermineMediaType("TRACK.FLAC"),
              Optional(Eq("audio/flac")));

  EXPECT_EQ(assessor->DetermineFormatType("audio/mpeg"), FormatType::kId3);
  EXPECT_EQ(assessor->DetermineFormatType("audio/flac"), FormatType::kId3);

  std::string mp3 =
      absl::StrCat(MakeId3v2Tag(3, 0, "TAG!"), "\xFF\xFB\x90\x64");
  riegeli::StringReader<> mp3_reader(mp3);
  EXPECT_THAT(assessor->DetermineMediaType(mp3_reader),
              IsOkAndHolds(Optional(Eq("audio/mpeg"))));
  EXPECT_EQ(mp3_reader.pos(), 0);

  std::string flac = absl::StrCat(MakeId3v2Tag(4, 0, "TAG!"),
                                  absl::string_view("fLaC\x00\x00\x00\x22", 8));
  riegeli::StringReader<> flac_reader(flac);
  EXPECT_THAT(assessor->DetermineMediaType(flac_reader),
              IsOkAndHolds(Optional(Eq("audio/flac"))));
  EXPECT_EQ(flac_reader.pos(), 0);

  FailingReader failing_reader;
  EXPECT_THAT(
      assessor->DetermineMediaType(failing_reader),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("Simulated I/O")));

  PrefixThenFailReader mid_stream_fail(MakeId3v2Tag(4, 0, "TAG!"));
  EXPECT_THAT(assessor->DetermineMediaType(mid_stream_fail),
              StatusIs(absl::StatusCode::kInternal,
                       HasSubstr("Simulated mid-stream I/O")));

  riegeli::StringReader<> closed_reader(
      absl::string_view("fLaC\x00\x00\x00\x22", 8));
  closed_reader.Close();
  EXPECT_THAT(assessor->DetermineMediaType(closed_reader),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

}  // namespace
}  // namespace credentio
