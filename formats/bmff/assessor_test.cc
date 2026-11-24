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

#include "formats/bmff/assessor.h"

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "formats/bmff/test_utils.h"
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

TEST(IsSupportedTest, FailsForTooFewBytes) {
  std::string image = "a";
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, FalseOnReaderFailure) {
  FailingReader failing_reader;
  EXPECT_FALSE(BmffAssessor().IsSupported(failing_reader));

  PrefixThenFailReader mid_ftyp_fail(
      std::string("\x00\x00\x00\x14"
                  "ftyp",
                  8));
  EXPECT_FALSE(BmffAssessor().IsSupported(mid_ftyp_fail));

  PrefixThenFailReader mid_scan_fail(credentio_testing::Box("wide", ""));
  EXPECT_FALSE(BmffAssessor().IsSupported(mid_scan_fail));

  std::string mp4 = credentio_testing::Box("ftyp", "mp420000isom");
  riegeli::StringReader<> closed_reader(mp4);
  closed_reader.Close();
  EXPECT_FALSE(BmffAssessor().IsSupported(closed_reader));
}

TEST(IsSupportedTest, FailsForNotStartingWithFtyp) {
  std::string image = "this_is_not_a_bmff";
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, ValidStartingFtype) {
  std::string image = credentio_testing::Box("ftyp", "heictest");
  riegeli::StringReader<> input(image);
  EXPECT_TRUE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, ValidStartingMoov) {
  std::string image = credentio_testing::Box("moov", "data");
  riegeli::StringReader<> input(image);
  EXPECT_TRUE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, UnsupportedFileType) {
  std::string image = credentio_testing::Box("ftyp", "testtest");
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, SupportedFileTypeWithCompatibleBrand) {
  std::string image = credentio_testing::Box("ftyp", "testtestmp42");
  riegeli::StringReader<> input(image);
  EXPECT_TRUE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, ValidStartingBytesAtOffset2) {
  std::string image =
      absl::StrCat("ab", credentio_testing::Box("ftyp", "heictest"));
  riegeli::StringReader<> input(image);

  // Invalid at 0
  EXPECT_FALSE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);

  // Valid at 2
  ASSERT_TRUE(input.Seek(2));
  EXPECT_TRUE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 2);
}

TEST(IsSupportedTest, StopsEarlyAfterFtyp) {
  // Supported major brand followed by invalid truncated box data.
  // Assessor should stop immediately and declare it supported, ignoring later
  // invalid data.
  std::string image = absl::StrCat(credentio_testing::Box("ftyp", "heictest"),
                                   "invalid_truncated_box_data");
  riegeli::StringReader<> input(image);
  EXPECT_TRUE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, StopsEarlyAfterFtypCompatibleBrand) {
  // Supported compatible brand in ftyp followed by truncated box data should be
  // supported.
  std::string image =
      absl::StrCat(credentio_testing::Box("ftyp", "testtestmp42"),
                   "invalid_truncated_box_data");
  riegeli::StringReader<> input(image);
  EXPECT_TRUE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, StopsEarlyOnUnsupportedFtypAndIgnoresMoov) {
  // Unsupported ftyp followed by a moov box.
  // Assessor should terminate early and return unsupported (false) since it
  // shouldn't inspect moov.
  std::string image = absl::StrCat(credentio_testing::Box("ftyp", "testtest"),
                                   credentio_testing::Box("moov", "data"));
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, StopsEarlyAfterMoov) {
  // Supported moov box followed by invalid truncated box data.
  // Assessor should terminate early indicating supported (true).
  std::string image = absl::StrCat(credentio_testing::Box("moov", "data"),
                                   "invalid_truncated_box_data");
  riegeli::StringReader<> input(image);
  EXPECT_TRUE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, FtypBoxTooSmallForBrandsDoesNotUnderflow) {
  // ftyp box size of 8 bytes followed by data containing a supported brand "qt
  // "
  std::string image =
      absl::StrCat(credentio_testing::BadBox("ftyp", "", 8), "unkn0000qt  ");
  riegeli::StringReader<> input(image);
  EXPECT_FALSE(BmffAssessor().IsSupported(input));
  EXPECT_EQ(input.pos(), 0);
}

TEST(IsSupportedTest, SupportsExpandedBmffBrands) {
  const struct {
    absl::string_view ftyp_payload;
    bool expected;
  } kCases[] = {
      {"mp420000isom", true},         {"isom0000mp41", true},
      {"qt  0000qt  ", true},         {"heix0000mif1", true},
      {"heim0000msf1", true},         {"heis0000msf1", true},
      {"avif0000mif1", true},         {"avis0000msf1", true},
      {"heif0000mif1", true},         {"M4A 0000isommp42", true},
      {"M4B 0000isom", true},         {"mif10000M4A ", true},
      {"mif10000mif1miafheic", true}, {"mif10000mif1miafavif", true},
      {"mif10000mif1miaf", true},     {"msf10000msf1", true},
      {"unkn0000unkn", false},
  };

  for (const auto& tc : kCases) {
    std::string asset = credentio_testing::Box("ftyp", tc.ftyp_payload);
    riegeli::StringReader<> input(asset);
    EXPECT_EQ(BmffAssessor().IsSupported(input), tc.expected)
        << tc.ftyp_payload;
    EXPECT_EQ(input.pos(), 0);
  }
}

TEST(IsSupportedTest, FindsMoovAfterLeadingAtomsAndRestoresPosition) {
  {
    std::string inline_qt =
        absl::StrCat(credentio_testing::Box("wide", ""),
                     credentio_testing::Box("mdat", "frames"),
                     credentio_testing::Box("moov", "meta"));
    riegeli::StringReader<> input(inline_qt);
    EXPECT_TRUE(BmffAssessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string large_mdat_qt =
        absl::StrCat("ab", credentio_testing::Box("wide", ""),
                     credentio_testing::Box("mdat", std::string(6000, '\0')),
                     credentio_testing::Box("moov", "meta"));
    riegeli::StringReader<> input(large_mdat_qt);
    ASSERT_TRUE(input.Seek(2));
    EXPECT_TRUE(BmffAssessor().IsSupported(input));
    EXPECT_EQ(input.pos(), 2);
  }
}

TEST(GetFormatTypeTest, ReturnsBmff) {
  EXPECT_EQ(BmffAssessor().GetFormatType(), FormatType::kBmff);
}

TEST(GetExtensionRegistryTest, RegistersAllBmffExtensions) {
  auto entry_matcher = [](absl::string_view ext, absl::string_view media_type) {
    return AllOf(
        Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension, ext),
        Field(&MediaTypeProcessor::ExtensionRegistryEntry::default_media_type,
              media_type),
        Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                  alternative_media_types,
              IsEmpty()));
  };

  EXPECT_THAT(BmffAssessor().GetExtensionRegistry(),
              ElementsAre(entry_matcher("mov", "video/quicktime"),
                          entry_matcher("mp4", "video/mp4"),
                          entry_matcher("m4a", "audio/mp4"),
                          entry_matcher("m4b", "audio/mp4"),
                          entry_matcher("heic", "image/heic"),
                          entry_matcher("heix", "image/heic"),
                          entry_matcher("heim", "image/heic"),
                          entry_matcher("heis", "image/heic"),
                          entry_matcher("avif", "image/avif"),
                          entry_matcher("avis", "image/avif"),
                          entry_matcher("heif", "image/heif")));
}

TEST(DetermineMediaTypeTest, DisambiguatesMajorBrandsWithoutConsuming) {
  const struct {
    absl::string_view ftyp_payload;
    absl::string_view expected_mime;
  } kCases[] = {
      {"mp420000isom", "video/mp4"},       {"isom0000mp41", "video/mp4"},
      {"M4A 0000isommp42", "audio/mp4"},   {"M4B 0000isom", "audio/mp4"},
      {"qt  0000qt  ", "video/quicktime"}, {"heic0000mif1", "image/heic"},
      {"heix0000mif1", "image/heic"},      {"heim0000msf1", "image/heic"},
      {"heis0000msf1", "image/heic"},      {"avif0000mif1", "image/avif"},
      {"avis0000msf1", "image/avif"},      {"heif0000mif1", "image/heif"},
  };

  for (const auto& tc : kCases) {
    std::string asset = credentio_testing::Box("ftyp", tc.ftyp_payload);
    riegeli::StringReader<> input(asset);
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq(tc.expected_mime)))
        << tc.ftyp_payload;
    EXPECT_EQ(input.pos(), 0);
  }
}

TEST(DetermineMediaTypeTest,
     PrioritizesSpecificCompatibleBrandOverGenericMif1AndMsf1) {
  const struct {
    absl::string_view ftyp_payload;
    absl::string_view expected_mime;
  } kCases[] = {
      {"mif10000mif1miafheic", "image/heic"},
      {"msf10000msf1heis", "image/heic"},
      {"mif10000mif1miafavif", "image/avif"},
      {"msf10000msf1avis", "image/avif"},
      {"mif10000M4A ", "audio/mp4"},
      {"mif10000mif1miaf", "image/heif"},
      {"msf10000msf1", "image/heif"},
      {"unkn0000unknmif1", "image/heif"},
      {"unkn0000mif1avif", "image/avif"},
  };

  for (const auto& tc : kCases) {
    std::string asset = credentio_testing::Box("ftyp", tc.ftyp_payload);
    riegeli::StringReader<> input(asset);
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq(tc.expected_mime)))
        << tc.ftyp_payload;
    EXPECT_EQ(input.pos(), 0);
  }
}

TEST(DetermineMediaTypeTest, Supports64BitExtendedSizeBoxes) {
  {
    std::string direct_big = credentio_testing::BigBox("ftyp", "avif0000mif1");
    riegeli::StringReader<> input(direct_big);
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("image/avif")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string second_big =
        absl::StrCat(credentio_testing::Box("wide", ""),
                     credentio_testing::BigBox("ftyp", "heic0000mif1"));
    riegeli::StringReader<> input(second_big);
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("image/heic")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string far_big =
        absl::StrCat(credentio_testing::BigBox("mdat", std::string(6000, '\0')),
                     credentio_testing::BigBox("ftyp", "M4A 0000isom"));
    riegeli::StringReader<> input(far_big);
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("audio/mp4")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    // Extended-size box straddling the initial 4096-byte pull boundary forces
    // `Pull(offset + 16)` to reallocate `PullableReader`'s scratch buffer after
    // `Pull(offset + 8)` succeeded.
    std::string boundary_big =
        absl::StrCat(credentio_testing::Box("free", std::string(4076, '\0')),
                     credentio_testing::BigBox("moov", "meta"));
    StreamingFragmentedReader input(boundary_big);
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("video/quicktime")));
  }
}

TEST(DetermineMediaTypeTest,
     FindsFtypOrMoovAfterLeadingBoxesAndRestoresOffset) {
  {
    std::string inline_qt =
        absl::StrCat(credentio_testing::Box("wide", ""),
                     credentio_testing::Box("mdat", "frames"),
                     credentio_testing::Box("moov", "meta"));
    riegeli::StringReader<> input(inline_qt);
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("video/quicktime")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string far_ftyp =
        absl::StrCat("ab", credentio_testing::Box("free", ""),
                     credentio_testing::Box("mdat", std::string(6000, '\0')),
                     credentio_testing::Box("ftyp", "mp420000isom"));
    riegeli::StringReader<> input(far_ftyp);
    EXPECT_EQ(BmffAssessor().DetermineMediaType(input), std::nullopt);
    EXPECT_EQ(input.pos(), 0);

    ASSERT_TRUE(input.Seek(2));
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("video/mp4")));
    EXPECT_EQ(input.pos(), 2);
  }
  {
    std::string far_moov = absl::StrCat(
        "ab", credentio_testing::Box("mdat", std::string(6000, '\0')),
        credentio_testing::Box("moov", "meta"));
    riegeli::StringReader<> input(far_moov);
    ASSERT_TRUE(input.Seek(2));
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("video/quicktime")));
    EXPECT_EQ(input.pos(), 2);
  }
}

TEST(DetermineMediaTypeTest, NonSeekableFragmentedStream) {
  {
    std::string avif = credentio_testing::Box("ftyp", "avif0000mif1");
    StreamingFragmentedReader input(avif);
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("image/avif")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string leading_heic =
        absl::StrCat(credentio_testing::Box("wide", ""),
                     credentio_testing::Box("free", "pad!"),
                     credentio_testing::Box("ftyp", "heic0000mif1"));
    StreamingFragmentedReader input(leading_heic);
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("image/heic")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string leading_qt =
        absl::StrCat(credentio_testing::Box("wide", ""),
                     credentio_testing::Box("mdat", "frames"),
                     credentio_testing::Box("moov", "meta"));
    StreamingFragmentedReader input(leading_qt);
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("video/quicktime")));
    EXPECT_EQ(input.pos(), 0);
  }
  {
    // Leading `mdat` exceeding 4 KiB on a non-seekable stream skips random
    // access fallback and returns `std::nullopt`.
    std::string far_ftyp =
        absl::StrCat(credentio_testing::Box("mdat", std::string(6000, '\0')),
                     credentio_testing::Box("ftyp", "mp420000isom"));
    StreamingFragmentedReader input(far_ftyp);
    EXPECT_EQ(BmffAssessor().DetermineMediaType(input), std::nullopt);
    EXPECT_EQ(input.pos(), 0);
  }
  {
    // Truncated `ftyp` on a non-seekable stream must not match partial brands.
    std::string truncated_heic =
        credentio_testing::BadBox("ftyp", "heic", /*data_size=*/20);
    StreamingFragmentedReader input(truncated_heic);
    EXPECT_EQ(BmffAssessor().DetermineMediaType(input), std::nullopt);

    PrefixThenFailReader truncated_mif1(
        credentio_testing::BadBox("ftyp", "mif10000", /*data_size=*/20));
    EXPECT_EQ(BmffAssessor().DetermineMediaType(truncated_mif1), std::nullopt);
  }
}

TEST(DetermineMediaTypeTest,
     SupportsLargeFtypAndBoundaryOffsetFtypAndRestoresOffset) {
  {
    // `ftyp` larger than 4 KiB with specific brand past 4 KiB exercises the
    // compatible-brand tail seek loop.
    std::string padding_brands;
    padding_brands.reserve(4400);
    for (int i = 0; i < 1100; ++i) {
      padding_brands.append("miaf");
    }
    std::string ftyp_payload = absl::StrCat("mif10000", padding_brands, "avif");
    std::string huge_ftyp =
        absl::StrCat("ab", credentio_testing::Box("ftyp", ftyp_payload));
    riegeli::StringReader<> input(huge_ftyp);
    ASSERT_TRUE(input.Seek(2));
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("image/avif")));
    EXPECT_EQ(input.pos(), 2);
  }
  {
    // `ftyp` starting at exact offset 4088 (`payload_offset = 4096`) exercises
    // `DetermineMediaTypeFromFtypBySeeking`.
    std::string boundary_ftyp = absl::StrCat(
        "ab", credentio_testing::Box("free", std::string(4080, '\0')),
        credentio_testing::Box("ftyp", "mif10000miafheic"));
    riegeli::StringReader<> input(boundary_ftyp);
    ASSERT_TRUE(input.Seek(2));
    EXPECT_THAT(BmffAssessor().DetermineMediaType(input),
                Optional(Eq("image/heic")));
    EXPECT_EQ(input.pos(), 2);
  }
}

TEST(DetermineMediaTypeTest, RejectsUnsupportedTruncatedAndMalformedBoxes) {
  {
    riegeli::StringReader<> short_input("ftyp");
    EXPECT_EQ(BmffAssessor().DetermineMediaType(short_input), std::nullopt);
    EXPECT_EQ(short_input.pos(), 0);
  }
  {
    std::string unsupported_ftyp =
        absl::StrCat(credentio_testing::Box("ftyp", "unkn0000unkn"),
                     credentio_testing::Box("moov", "meta"));
    riegeli::StringReader<> input(unsupported_ftyp);
    EXPECT_EQ(BmffAssessor().DetermineMediaType(input), std::nullopt);
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string oversized_ftyp =
        credentio_testing::BadBox("ftyp", "heic0000", /*data_size=*/100);
    riegeli::StringReader<> input(oversized_ftyp);
    EXPECT_EQ(BmffAssessor().DetermineMediaType(input), std::nullopt);
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string short_ftyp_payload =
        credentio_testing::BadBox("ftyp", "heic", /*data_size=*/12);
    riegeli::StringReader<> input(short_ftyp_payload);
    EXPECT_EQ(BmffAssessor().DetermineMediaType(input), std::nullopt);
    EXPECT_EQ(input.pos(), 0);
  }
  {
    std::string malformed_second_box = absl::StrCat(
        credentio_testing::Box("wide", ""),
        credentio_testing::BadBox("ftyp", "heic0000", /*data_size=*/4));
    riegeli::StringReader<> input(malformed_second_box);
    EXPECT_EQ(BmffAssessor().DetermineMediaType(input), std::nullopt);
    EXPECT_EQ(input.pos(), 0);
  }
  {
    // 64-bit extended box with `largesize = UINT64_MAX - 7` after an 8-byte box
    // (`8 + largesize` wraps to `0` if unchecked) must reject without looping.
    std::string wraparound_big_box =
        absl::StrCat(credentio_testing::Box("wide", ""),
                     absl::string_view("\x00\x00\x00\x01"
                                       "free\xff\xff\xff\xff\xff\xff\xff\xf8",
                                       16),
                     credentio_testing::Box("ftyp", "heic0000mif1"));
    riegeli::StringReader<> input(wraparound_big_box);
    EXPECT_EQ(BmffAssessor().DetermineMediaType(input), std::nullopt);
    EXPECT_EQ(input.pos(), 0);
  }
}

TEST(CoreMediaTypeAssessorTest, ResolvesBmffExtensionsAssetsAndFormats) {
  std::unique_ptr<MediaTypeAssessor> assessor = CreateCoreMediaTypeAssessor();
  ASSERT_NE(assessor, nullptr);

  EXPECT_THAT(assessor->DetermineMediaType("clip.mov"),
              Optional(Eq("video/quicktime")));
  EXPECT_THAT(assessor->DetermineMediaType("VIDEO.MP4"),
              Optional(Eq("video/mp4")));
  EXPECT_THAT(assessor->DetermineMediaType("track.m4a"),
              Optional(Eq("audio/mp4")));
  EXPECT_THAT(assessor->DetermineMediaType("BOOK.M4B"),
              Optional(Eq("audio/mp4")));
  EXPECT_THAT(assessor->DetermineMediaType("photo.heic"),
              Optional(Eq("image/heic")));
  EXPECT_THAT(assessor->DetermineMediaType("photo.heix"),
              Optional(Eq("image/heic")));
  EXPECT_THAT(assessor->DetermineMediaType("seq.heim"),
              Optional(Eq("image/heic")));
  EXPECT_THAT(assessor->DetermineMediaType("seq.heis"),
              Optional(Eq("image/heic")));
  EXPECT_THAT(assessor->DetermineMediaType("still.avif"),
              Optional(Eq("image/avif")));
  EXPECT_THAT(assessor->DetermineMediaType("anim.avis"),
              Optional(Eq("image/avif")));
  EXPECT_THAT(assessor->DetermineMediaType("generic.heif"),
              Optional(Eq("image/heif")));

  EXPECT_EQ(assessor->DetermineFormatType("video/mp4"), FormatType::kBmff);
  EXPECT_EQ(assessor->DetermineFormatType("audio/mp4"), FormatType::kBmff);
  EXPECT_EQ(assessor->DetermineFormatType("video/quicktime"),
            FormatType::kBmff);
  EXPECT_EQ(assessor->DetermineFormatType("image/heic"), FormatType::kBmff);
  EXPECT_EQ(assessor->DetermineFormatType("image/avif"), FormatType::kBmff);
  EXPECT_EQ(assessor->DetermineFormatType("image/heif"), FormatType::kBmff);

  const struct {
    std::string asset;
    absl::string_view expected_mime;
  } kAssets[] = {
      {credentio_testing::Box("ftyp", "mp420000isom"), "video/mp4"},
      {credentio_testing::Box("ftyp", "M4A 0000isom"), "audio/mp4"},
      {credentio_testing::Box("moov", "meta"), "video/quicktime"},
      {credentio_testing::Box("ftyp", "heic0000mif1"), "image/heic"},
      {credentio_testing::Box("ftyp", "avif0000mif1"), "image/avif"},
      {credentio_testing::Box("ftyp", "mif10000mif1"), "image/heif"},
  };

  for (const auto& tc : kAssets) {
    riegeli::StringReader<> reader(tc.asset);
    EXPECT_THAT(assessor->DetermineMediaType(reader),
                IsOkAndHolds(Optional(Eq(tc.expected_mime))));
    EXPECT_EQ(reader.pos(), 0);
  }

  FailingReader failing_reader;
  EXPECT_THAT(
      assessor->DetermineMediaType(failing_reader),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("Simulated I/O")));

  PrefixThenFailReader mid_ftyp_fail(
      std::string("\x00\x00\x00\x14"
                  "ftyp",
                  8));
  EXPECT_THAT(assessor->DetermineMediaType(mid_ftyp_fail),
              StatusIs(absl::StatusCode::kInternal,
                       HasSubstr("Simulated mid-stream I/O")));

  PrefixThenFailReader mid_scan_fail(credentio_testing::Box("wide", ""));
  EXPECT_THAT(assessor->DetermineMediaType(mid_scan_fail),
              StatusIs(absl::StatusCode::kInternal,
                       HasSubstr("Simulated mid-stream I/O")));

  std::string mp4 = credentio_testing::Box("ftyp", "mp420000isom");
  riegeli::StringReader<> closed_reader(mp4);
  closed_reader.Close();
  EXPECT_THAT(assessor->DetermineMediaType(closed_reader),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

}  // namespace
}  // namespace credentio
