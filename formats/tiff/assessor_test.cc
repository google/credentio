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

#include "formats/tiff/assessor.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "formats/core_media_type_assessor.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/string_reader.h"
#include "riegeli/bytes/string_writer.h"
#include "riegeli/endian/endian_writing.h"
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

std::string MakeTiffAsset(bool big_endian, uint32_t ifd0_offset,
                          const std::vector<uint16_t>& tags) {
  std::string out;
  riegeli::StringWriter<> writer(&out);
  if (big_endian) {
    writer.Write(absl::string_view("MM"));
    riegeli::WriteBigEndian<uint16_t>(42, writer);
    riegeli::WriteBigEndian<uint32_t>(ifd0_offset, writer);
  } else {
    writer.Write(absl::string_view("II"));
    riegeli::WriteLittleEndian<uint16_t>(42, writer);
    riegeli::WriteLittleEndian<uint32_t>(ifd0_offset, writer);
  }
  if (ifd0_offset > 8) {
    writer.Write(std::string(ifd0_offset - 8, '\0'));
  }
  if (big_endian) {
    riegeli::WriteBigEndian<uint16_t>(static_cast<uint16_t>(tags.size()),
                                      writer);
    for (uint16_t tag : tags) {
      riegeli::WriteBigEndian<uint16_t>(tag, writer);
      riegeli::WriteBigEndian<uint16_t>(1, writer);
      riegeli::WriteBigEndian<uint32_t>(1, writer);
      riegeli::WriteBigEndian<uint32_t>(0, writer);
    }
    riegeli::WriteBigEndian<uint32_t>(0, writer);
  } else {
    riegeli::WriteLittleEndian<uint16_t>(static_cast<uint16_t>(tags.size()),
                                         writer);
    for (uint16_t tag : tags) {
      riegeli::WriteLittleEndian<uint16_t>(tag, writer);
      riegeli::WriteLittleEndian<uint16_t>(1, writer);
      riegeli::WriteLittleEndian<uint32_t>(1, writer);
      riegeli::WriteLittleEndian<uint32_t>(0, writer);
    }
    riegeli::WriteLittleEndian<uint32_t>(0, writer);
  }
  writer.Close();
  return out;
}

TEST(IsAssetSupportedTest, FalseForTooFewBytes) {
  std::string image = "\xab";
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(TiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  std::vector<uint8_t> magic_only = {0x4d, 0x4d, 0x00, 0x2a};
  std::string four_byte_header(magic_only.begin(), magic_only.end());
  riegeli::StringReader<> truncated(four_byte_header);
  EXPECT_FALSE(TiffAssessor().IsSupported(truncated));
  EXPECT_EQ(truncated.pos(), 0);
}

TEST(IsAssetSupportedTest, FalseForInvalidBeginning) {
  std::string image = "this_is_not_a_tiff";
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(TiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsAssetSupportedTest, TrueForIfd0OffsetLessThan8) {
  // This is a TIFF file even though the IFD0 offset is invalid.
  std::vector<uint8_t> data = {0x49, 0x49, 0x2a, 0x00, 0x04, 0x00, 0x00, 0x00};
  std::string image(data.begin(), data.end());
  riegeli::StringReader<> input(image);
  EXPECT_TRUE(TiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsAssetSupportedTest, FalseOnReaderFailure) {
  FailingReader failing_reader;
  EXPECT_FALSE(TiffAssessor().IsSupported(failing_reader));

  riegeli::StringReader<> closed_reader(
      absl::string_view("II*\x00\x08\x00\x00\x00", 8));
  closed_reader.Close();
  EXPECT_FALSE(TiffAssessor().IsSupported(closed_reader));
}

TEST(IsAssetSupportedTest, TrueForTruncatedFileButValidHeader) {
  PrefixThenFailReader mid_stream_fail(
      std::string("II*\x00\x08\x00\x00\x00", 8));
  EXPECT_TRUE(TiffAssessor().IsSupported(mid_stream_fail));
}

TEST(IsAssetSupportedTest, ValidStartingBigEndianBytes) {
  std::vector<uint8_t> data = {0x4d, 0x4d, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x08};
  std::string image(data.begin(), data.end());
  riegeli::StringReader<> input(image);
  EXPECT_TRUE(TiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsAssetSupportedTest, ValidStartingLittleEndianBytes) {
  std::vector<uint8_t> data = {0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00};
  std::string image(data.begin(), data.end());
  riegeli::StringReader<> input(image);
  EXPECT_TRUE(TiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsAssetSupportedTest, ValidStartingBigEndianBytesAtOffset2) {
  std::vector<uint8_t> data = {'a',  'b',  0x4d, 0x4d, 0x00,
                               0x2a, 0x00, 0x00, 0x00, 0x08};
  std::string image(data.begin(), data.end());
  riegeli::StringReader<> input(image);

  // Invalid at 0
  EXPECT_FALSE(TiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  // Valid at 2
  ASSERT_TRUE(input.Seek(2));
  EXPECT_TRUE(TiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 2);
}

TEST(IsAssetSupportedTest, ValidStartingLittleEndianBytesAtOffset2) {
  std::vector<uint8_t> data = {'a',  'b',  0x49, 0x49, 0x2a,
                               0x00, 0x08, 0x00, 0x00, 0x00};
  std::string image(data.begin(), data.end());
  riegeli::StringReader<> input(image);

  // Invalid at 0
  EXPECT_FALSE(TiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  // Valid at 2
  ASSERT_TRUE(input.Seek(2));
  EXPECT_TRUE(TiffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 2);
}

TEST(IsAssetSupportedTest, SupportsTiffAndDngWithoutConsumingReader) {
  {
    std::string tiff = MakeTiffAsset(/*big_endian=*/false, 8, {0x0100, 0x0101});
    riegeli::StringReader<> input(tiff);
    EXPECT_TRUE(TiffAssessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string dng_le =
        MakeTiffAsset(/*big_endian=*/false, 8, {0x0100, 0xC612});
    riegeli::StringReader<> input(dng_le);
    EXPECT_TRUE(TiffAssessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string dng_be =
        MakeTiffAsset(/*big_endian=*/true, 8, {0x0100, 0xC612});
    riegeli::StringReader<> input(dng_be);
    EXPECT_TRUE(TiffAssessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string dng_far = absl::StrCat(
        "ab", MakeTiffAsset(/*big_endian=*/false, 6000, {0x0100, 0xC612}));
    riegeli::StringReader<> input(dng_far);
    ASSERT_TRUE(input.Seek(2));
    EXPECT_TRUE(TiffAssessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 2);
  }
}

TEST(GetFormatTypeTest, ReturnsTiff) {
  EXPECT_EQ(TiffAssessor().GetFormatType(), FormatType::kTiff);
}

TEST(GetExtensionRegistryTest, RegistersTiffTifAndDngExtensions) {
  EXPECT_THAT(
      TiffAssessor().GetExtensionRegistry(),
      ElementsAre(
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      Eq("tiff")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      Eq("image/tiff")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty())),
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      Eq("tif")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      Eq("image/tiff")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty())),
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      Eq("dng")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      Eq("image/x-adobe-dng")),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty()))));
}

TEST(DetermineMediaTypeTest, DisambiguatesTiffAndDngInBothEndiannesses) {
  {
    std::string tiff_le =
        MakeTiffAsset(/*big_endian=*/false, 8, {0x0100, 0x0101});
    riegeli::StringReader<> input(tiff_le);
    EXPECT_THAT(TiffAssessor().DetermineMediaType(input),
                Optional(Eq("image/tiff")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string tiff_be =
        MakeTiffAsset(/*big_endian=*/true, 8, {0x0100, 0x0101});
    riegeli::StringReader<> input(tiff_be);
    EXPECT_THAT(TiffAssessor().DetermineMediaType(input),
                Optional(Eq("image/tiff")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string dng_le =
        MakeTiffAsset(/*big_endian=*/false, 8, {0x0100, 0xC612});
    riegeli::StringReader<> input(dng_le);
    EXPECT_THAT(TiffAssessor().DetermineMediaType(input),
                Optional(Eq("image/x-adobe-dng")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string dng_be =
        MakeTiffAsset(/*big_endian=*/true, 8, {0x0100, 0xC612});
    riegeli::StringReader<> input(dng_be);
    EXPECT_THAT(TiffAssessor().DetermineMediaType(input),
                Optional(Eq("image/x-adobe-dng")));
    EXPECT_EQ(input.pos(), 0);
  }
}

TEST(DetermineMediaTypeTest, ScansFarIfd0ViaSeekAtNonZeroOffset) {
  {
    std::string dng_far = absl::StrCat(
        "ab", MakeTiffAsset(/*big_endian=*/false, 6000, {0x0100, 0xC612}));
    riegeli::StringReader<> input(dng_far);
    ASSERT_TRUE(input.Seek(2));
    EXPECT_THAT(TiffAssessor().DetermineMediaType(input),
                Optional(Eq("image/x-adobe-dng")));
    EXPECT_EQ(input.pos(), 2);
  }
  {
    std::string tiff_far = absl::StrCat(
        "ab", MakeTiffAsset(/*big_endian=*/true, 6000, {0x0100, 0x0101}));
    riegeli::StringReader<> input(tiff_far);
    ASSERT_TRUE(input.Seek(2));
    EXPECT_THAT(TiffAssessor().DetermineMediaType(input),
                Optional(Eq("image/tiff")));
    EXPECT_EQ(input.pos(), 2);
  }
}

TEST(DetermineMediaTypeTest, ScansIfd0CrossingMaxPullWindow) {
  std::vector<uint16_t> tags(400, 0x0100);
  {
    std::string large_tiff = MakeTiffAsset(/*big_endian=*/false, 8, tags);
    riegeli::StringReader<> input(large_tiff);
    EXPECT_THAT(TiffAssessor().DetermineMediaType(input),
                Optional(Eq("image/tiff")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    tags.back() = 0xC612;
    std::string large_dng = MakeTiffAsset(/*big_endian=*/false, 8, tags);
    riegeli::StringReader<> input(large_dng);
    EXPECT_THAT(TiffAssessor().DetermineMediaType(input),
                Optional(Eq("image/x-adobe-dng")));
    EXPECT_EQ(input.pos(), 0);
  }
}

TEST(DetermineMediaTypeTest, NonSeekableStreamHandlesInWindowAndFarIfd0) {
  std::string dng_near =
      MakeTiffAsset(/*big_endian=*/false, 8, {0x0100, 0xC612});
  StreamingFragmentedReader near_reader(dng_near);
  EXPECT_THAT(TiffAssessor().DetermineMediaType(near_reader),
              Optional(Eq("image/x-adobe-dng")));
  EXPECT_EQ(near_reader.pos(), 0);

  std::string dng_far =
      MakeTiffAsset(/*big_endian=*/false, 6000, {0x0100, 0xC612});
  StreamingFragmentedReader far_reader(dng_far);
  EXPECT_THAT(TiffAssessor().DetermineMediaType(far_reader),
              Optional(Eq("image/tiff")));
  EXPECT_EQ(far_reader.pos(), 0);
}

TEST(DetermineMediaTypeTest, TruncatedIfdAfterValidHeaderReturnsGenericTiff) {
  // 8-byte minimal header whose IFD0 offset (8) is at EOF.
  riegeli::StringReader<> header_only(
      absl::string_view("II*\x00\x08\x00\x00\x00", 8));
  EXPECT_THAT(TiffAssessor().DetermineMediaType(header_only),
              Optional(Eq("image/tiff")));
  EXPECT_EQ(header_only.pos(), 0);

  // Truncated mid-IFD after the first 12-byte entry.
  std::string full_tiff =
      MakeTiffAsset(/*big_endian=*/false, 8, {0x0100, 0x0101});
  riegeli::StringReader<> mid_ifd(
      absl::string_view(full_tiff).substr(0, 8 + 2 + 12 + 4));
  EXPECT_THAT(TiffAssessor().DetermineMediaType(mid_ifd),
              Optional(Eq("image/tiff")));
  EXPECT_EQ(mid_ifd.pos(), 0);

  // Far IFD0 offset (6000) past EOF on seekable reader.
  std::string far_truncated =
      MakeTiffAsset(/*big_endian=*/false, 6000, {0xC612}).substr(0, 16);
  riegeli::StringReader<> far_eof(far_truncated);
  EXPECT_THAT(TiffAssessor().DetermineMediaType(far_eof),
              Optional(Eq("image/tiff")));
  EXPECT_EQ(far_eof.pos(), 0);
}

TEST(DetermineMediaTypeTest, InvalidHeaderOrIfd0OffsetReturnsNullopt) {
  riegeli::StringReader<> invalid_magic("not_a_tiff_asset");
  EXPECT_EQ(TiffAssessor().DetermineMediaType(invalid_magic), std::nullopt);
  EXPECT_EQ(invalid_magic.pos(), 0);

  riegeli::StringReader<> truncated(absl::string_view("II*\x00", 4));
  EXPECT_EQ(TiffAssessor().DetermineMediaType(truncated), std::nullopt);
  EXPECT_EQ(truncated.pos(), 0);

  riegeli::StringReader<> bad_offset_le(
      absl::string_view("II*\x00\x07\x00\x00\x00", 8));
  EXPECT_EQ(TiffAssessor().DetermineMediaType(bad_offset_le), std::nullopt);
  EXPECT_EQ(bad_offset_le.pos(), 0);

  riegeli::StringReader<> bad_offset_be(
      absl::string_view("MM\x00*\x00\x00\x00\x07", 8));
  EXPECT_EQ(TiffAssessor().DetermineMediaType(bad_offset_be), std::nullopt);
  EXPECT_EQ(bad_offset_be.pos(), 0);
}

TEST(CoreMediaTypeAssessorTest, ResolvesTiffAndDngExtensionsAssetsAndFormats) {
  std::unique_ptr<MediaTypeAssessor> assessor = CreateCoreMediaTypeAssessor();
  ASSERT_NE(assessor, nullptr);

  EXPECT_THAT(assessor->DetermineMediaType("scan.tiff"),
              Optional(Eq("image/tiff")));
  EXPECT_THAT(assessor->DetermineMediaType("SCAN.TIF"),
              Optional(Eq("image/tiff")));
  EXPECT_THAT(assessor->DetermineMediaType("raw.dng"),
              Optional(Eq("image/x-adobe-dng")));
  EXPECT_THAT(assessor->DetermineMediaType("RAW.DNG"),
              Optional(Eq("image/x-adobe-dng")));

  EXPECT_EQ(assessor->DetermineFormatType("image/tiff"), FormatType::kTiff);
  EXPECT_EQ(assessor->DetermineFormatType("image/x-adobe-dng"),
            FormatType::kTiff);

  std::string tiff = MakeTiffAsset(/*big_endian=*/false, 8, {0x0100});
  riegeli::StringReader<> tiff_reader(tiff);
  EXPECT_THAT(assessor->DetermineMediaType(tiff_reader),
              IsOkAndHolds(Optional(Eq("image/tiff"))));
  EXPECT_EQ(tiff_reader.pos(), 0);

  std::string dng = MakeTiffAsset(/*big_endian=*/true, 8, {0xC612});
  riegeli::StringReader<> dng_reader(dng);
  EXPECT_THAT(assessor->DetermineMediaType(dng_reader),
              IsOkAndHolds(Optional(Eq("image/x-adobe-dng"))));
  EXPECT_EQ(dng_reader.pos(), 0);

  FailingReader failing_reader;
  EXPECT_THAT(
      assessor->DetermineMediaType(failing_reader),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("Simulated I/O")));

  PrefixThenFailReader mid_stream_fail(
      std::string("II*\x00\x08\x00\x00\x00", 8));
  EXPECT_THAT(assessor->DetermineMediaType(mid_stream_fail),
              StatusIs(absl::StatusCode::kInternal,
                       HasSubstr("Simulated mid-stream I/O")));

  riegeli::StringReader<> closed_reader(
      absl::string_view("II*\x00\x08\x00\x00\x00", 8));
  closed_reader.Close();
  EXPECT_THAT(assessor->DetermineMediaType(closed_reader),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

}  // namespace
}  // namespace credentio
