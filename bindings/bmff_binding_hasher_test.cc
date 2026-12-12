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

#include "bindings/bmff_binding_hasher.h"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "bindings/binding_hasher.h"
#include "constants/labels.h"
#include "formats/bmff/test_utils.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "proto/bmff_based_hash_assertion.pb.h"
#include "proto/manifest.pb.h"
#include "riegeli/bytes/string_reader.h"
#include "testing/test_string_utils.h"

namespace credentio {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::credentio_testing::BigBox;
using ::credentio_testing::Box;
using ::credentio_testing::BoxFlags;
using ::credentio_testing::BoxVersion;
using ::credentio_testing::StreamingTestReader;
using ::credentio_testing::Uint64Str;
using ::credentio_testing::UuidBoxPayload;
using ::testing::Eq;
using ::testing::Ne;

std::optional<std::string> ComputeExpectedDigest(
    absl::string_view contents, std::vector<BindingHasher::Chunk> chunks) {
  riegeli::StringReader<> input(contents);
  StatusBindingHasherTracker tracker;
  auto hasher = BindingHasher::Create("sha256", std::move(chunks), tracker);
  if (hasher == nullptr || !tracker.status().ok()) {
    return std::nullopt;
  }
  std::optional<std::string> digest = hasher->Digest(input, tracker);
  if (!tracker.status().ok()) {
    return std::nullopt;
  }
  return digest;
}

TEST(BmffBindingHasherTest, DigestInvalidInput) {
  riegeli::StringReader<> input("some fake content");
  BmffBasedHashAssertion assertion;
  StatusBindingHasherTracker tracker;
  BmffBindingHasher hasher(&assertion, &tracker);
  EXPECT_THAT(hasher.Digest(input), Eq(std::nullopt));
  EXPECT_THAT(tracker.status(), StatusIs(absl::StatusCode::kDataLoss));
}

TEST(BmffBindingHasherTest, XPathBypassWithBracketBoxType) {
  std::string contents1 = credentio_testing::Box("[moo", "payload1_data_here");
  std::string contents2 = credentio_testing::Box("[moo", "payload2_data_here");
  riegeli::StringReader<> input1(contents1);
  riegeli::StringReader<> input2(contents2);

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");
  auto* exclusion = assertion.add_exclusions();
  exclusion->set_xpath("/moov");

  StatusBindingHasherTracker tracker1;
  BmffBindingHasher hasher1(&assertion, &tracker1);
  auto digest1 = hasher1.Digest(input1);
  ASSERT_TRUE(digest1.has_value());
  EXPECT_THAT(tracker1.status(), IsOk());

  StatusBindingHasherTracker tracker2;
  BmffBindingHasher hasher2(&assertion, &tracker2);
  auto digest2 = hasher2.Digest(input2);
  ASSERT_TRUE(digest2.has_value());
  EXPECT_THAT(tracker2.status(), IsOk());

  // Without the fix, "[moo" was treated as matching "/moov", causing the entire
  // box payload to be excluded and making digest1 == digest2.
  // With the fix, the box is not excluded, so different payloads produce
  // different digests.
  EXPECT_THAT(digest1, Ne(digest2));
}

TEST(BmffBindingHasherTest, SkipsChildrenOfFullyExcludedContainer) {
  std::string contents1 = absl::StrCat(
      credentio_testing::Box(
          "moov",
          absl::StrCat(credentio_testing::Box("trak", "trak_payload_1"),
                       credentio_testing::Box("udta", "udta_payload_1"))),
      credentio_testing::Box("mdat", "media_payload"));
  std::string contents2 = absl::StrCat(
      credentio_testing::Box(
          "moov",
          absl::StrCat(credentio_testing::Box("trak", "trak_payload_2"),
                       credentio_testing::Box("udta", "udta_payload_2"))),
      credentio_testing::Box("mdat", "media_payload"));
  riegeli::StringReader<> input1(contents1);
  riegeli::StringReader<> input2(contents2);
  riegeli::StringReader<> baseline_input(contents1);

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");
  assertion.add_exclusions()->set_xpath("/moov");
  auto* trak_exclusion = assertion.add_exclusions();
  trak_exclusion->set_xpath("/moov/trak");
  auto* subset = trak_exclusion->add_subsets();
  subset->set_offset(8);
  subset->set_length(4);
  assertion.add_exclusions()->set_xpath("/moov/udta");

  BmffBasedHashAssertion baseline_assertion;
  baseline_assertion.set_alg("sha256");
  baseline_assertion.add_exclusions()->set_xpath("/moov");

  StatusBindingHasherTracker tracker1;
  BmffBindingHasher hasher1(&assertion, &tracker1);
  auto digest1 = hasher1.Digest(input1);
  ASSERT_TRUE(digest1.has_value());
  EXPECT_THAT(tracker1.status(), IsOk());

  StatusBindingHasherTracker tracker2;
  BmffBindingHasher hasher2(&assertion, &tracker2);
  auto digest2 = hasher2.Digest(input2);
  ASSERT_TRUE(digest2.has_value());
  EXPECT_THAT(tracker2.status(), IsOk());

  StatusBindingHasherTracker baseline_tracker;
  BmffBindingHasher baseline_hasher(&baseline_assertion, &baseline_tracker);
  auto baseline_digest = baseline_hasher.Digest(baseline_input);
  ASSERT_TRUE(baseline_digest.has_value());
  EXPECT_THAT(baseline_tracker.status(), IsOk());

  EXPECT_THAT(digest1, Eq(digest2));
  EXPECT_THAT(digest1, Eq(baseline_digest));
}

TEST(BmffBindingHasherTest,
     SkipsMalformedSubBoxesInsideFullyExcludedContainer) {
  std::string contents = absl::StrCat(
      credentio_testing::Box("moov",
                             credentio_testing::Box("udta", "not a valid box")),
      credentio_testing::Box("mdat", "media_payload"));
  riegeli::StringReader<> input(contents);

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");
  assertion.add_exclusions()->set_xpath("/moov/udta");

  StatusBindingHasherTracker tracker;
  BmffBindingHasher hasher(&assertion, &tracker);
  EXPECT_THAT(hasher.Digest(input), Ne(std::nullopt));
  EXPECT_THAT(tracker.status(), IsOk());
}

TEST(BmffBindingHasherTest, StreamingReaderMatchesRandomAccessDigest) {
  std::string ftyp = Box("ftyp", "isomisom");
  std::string uuid =
      Box("uuid", UuidBoxPayload(kC2paBmffBoxUuid, BoxVersion(0), BoxFlags(0),
                                 "manifest_payload"));
  std::string mvhd =
      Box("mvhd", absl::StrCat(BoxVersion(0), BoxFlags(0), "mvhd_payload"));
  std::string hdlr =
      Box("hdlr", absl::StrCat(BoxVersion(0), BoxFlags(0), "hdlr_payload"));
  std::string trak = BigBox("trak", Box("mdia", hdlr));
  std::string moov = Box("moov", absl::StrCat(mvhd, trak));
  std::string mdat = Box("mdat", "video_frames_payload");
  std::string contents = absl::StrCat(ftyp, uuid, moov, mdat);

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");
  // Whole-box exclusion matched by header + payload `data`.
  auto* uuid_excl = assertion.add_exclusions();
  uuid_excl->set_xpath("/uuid");
  auto* uuid_data = uuid_excl->add_data();
  uuid_data->set_offset(8);
  uuid_data->set_value(kC2paBmffBoxUuid);
  // Subset exclusions spanning header and payload inside a nested FullBox.
  auto* mvhd_excl = assertion.add_exclusions();
  mvhd_excl->set_xpath("/moov/mvhd");
  auto* subset1 = mvhd_excl->add_subsets();
  subset1->set_offset(0);
  subset1->set_length(4);
  auto* subset2 = mvhd_excl->add_subsets();
  subset2->set_offset(10);
  subset2->set_length(6);

  riegeli::StringReader<> random_access_input(contents);
  StatusBindingHasherTracker random_access_tracker;
  std::optional<std::string> random_access_digest =
      BmffBindingHasher(&assertion, &random_access_tracker)
          .Digest(random_access_input);
  ASSERT_TRUE(random_access_digest.has_value());
  EXPECT_THAT(random_access_tracker.status(), IsOk());

  StreamingTestReader streaming_input(contents);
  StatusBindingHasherTracker streaming_tracker;
  std::optional<std::string> streaming_digest =
      BmffBindingHasher(&assertion, &streaming_tracker).Digest(streaming_input);
  ASSERT_TRUE(streaming_digest.has_value());
  EXPECT_THAT(streaming_tracker.status(), IsOk());

  EXPECT_EQ(*streaming_digest, *random_access_digest);
}

void ExpectMalformedOnRandomAccessAndStreaming(
    absl::string_view contents, const BmffBasedHashAssertion& assertion) {
  riegeli::StringReader<> random_access_input(contents);
  StatusBindingHasherTracker random_access_tracker;
  EXPECT_THAT(BmffBindingHasher(&assertion, &random_access_tracker)
                  .Digest(random_access_input),
              Eq(std::nullopt));
  EXPECT_THAT(random_access_tracker.status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       ::testing::HasSubstr("malformed")));

  StreamingTestReader streaming_input(contents);
  StatusBindingHasherTracker streaming_tracker;
  EXPECT_THAT(
      BmffBindingHasher(&assertion, &streaming_tracker).Digest(streaming_input),
      Eq(std::nullopt));
  EXPECT_THAT(streaming_tracker.status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       ::testing::HasSubstr("malformed")));
}

TEST(BmffBindingHasherTest, RejectsOverlappingSubsetExclusions) {
  std::string mdat = Box("mdat", "0123456789abcdef");

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");
  auto* mdat_excl = assertion.add_exclusions();
  mdat_excl->set_xpath("/mdat");
  auto* subset1 = mdat_excl->add_subsets();
  subset1->set_offset(4);
  subset1->set_length(6);
  auto* subset2 = mdat_excl->add_subsets();
  subset2->set_offset(8);
  subset2->set_length(4);

  ExpectMalformedOnRandomAccessAndStreaming(mdat, assertion);
}

TEST(BmffBindingHasherTest, RejectsOutOfOrderSubsetExclusions) {
  std::string mdat = Box("mdat", "0123456789abcdef");

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");
  auto* mdat_excl = assertion.add_exclusions();
  mdat_excl->set_xpath("/mdat");
  auto* subset1 = mdat_excl->add_subsets();
  subset1->set_offset(10);
  subset1->set_length(4);
  auto* subset2 = mdat_excl->add_subsets();
  subset2->set_offset(4);
  subset2->set_length(4);

  ExpectMalformedOnRandomAccessAndStreaming(mdat, assertion);
}

TEST(BmffBindingHasherTest, RejectsContainerSubsetOverlappingChildExclusion) {
  std::string mvhd = Box("mvhd", "mvhd_payload");
  std::string moov = Box("moov", mvhd);

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");
  auto* moov_excl = assertion.add_exclusions();
  moov_excl->set_xpath("/moov");
  auto* subset = moov_excl->add_subsets();
  subset->set_offset(0);
  subset->set_length(16);
  assertion.add_exclusions()->set_xpath("/moov/mvhd");

  ExpectMalformedOnRandomAccessAndStreaming(moov, assertion);
}

TEST(BmffBindingHasherTest, RejectsNegativeSubsetOffsetAtBoxStartZero) {
  std::string ftyp = Box("ftyp", "isomisom");

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");
  auto* ftyp_excl = assertion.add_exclusions();
  ftyp_excl->set_xpath("/ftyp");
  auto* subset = ftyp_excl->add_subsets();
  subset->set_offset(-4);
  subset->set_length(2);

  ExpectMalformedOnRandomAccessAndStreaming(ftyp, assertion);
}

TEST(BmffBindingHasherTest, RejectsNegativeSubsetOffsetBeforeBoxStart) {
  std::string contents =
      absl::StrCat(Box("ftyp", "isomisom"), Box("mdat", "0123456789abcdef"));

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");
  auto* mdat_excl = assertion.add_exclusions();
  mdat_excl->set_xpath("/mdat");
  auto* subset = mdat_excl->add_subsets();
  subset->set_offset(-4);
  subset->set_length(2);

  ExpectMalformedOnRandomAccessAndStreaming(contents, assertion);
}

TEST(BmffBindingHasherTest, RejectsOutOfBoundsSubsetOffset) {
  std::string mdat = Box("mdat", "0123456789abcdef");

  {
    BmffBasedHashAssertion assertion;
    assertion.set_alg("sha256");
    auto* mdat_excl = assertion.add_exclusions();
    mdat_excl->set_xpath("/mdat");
    auto* subset = mdat_excl->add_subsets();
    subset->set_offset(static_cast<int64_t>(mdat.size()));
    subset->set_length(2);

    ExpectMalformedOnRandomAccessAndStreaming(mdat, assertion);
  }

  {
    BmffBasedHashAssertion assertion;
    assertion.set_alg("sha256");
    auto* mdat_excl = assertion.add_exclusions();
    mdat_excl->set_xpath("/mdat");
    auto* subset = mdat_excl->add_subsets();
    subset->set_offset(100);
    subset->set_length(2);

    ExpectMalformedOnRandomAccessAndStreaming(mdat, assertion);
  }
}

TEST(BmffBindingHasherTest, AdjacentSubsetExclusionsSucceed) {
  std::string mdat = Box("mdat", "0123456789abcdef");

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");
  auto* mdat_excl = assertion.add_exclusions();
  mdat_excl->set_xpath("/mdat");
  auto* subset1 = mdat_excl->add_subsets();
  subset1->set_offset(4);
  subset1->set_length(4);
  auto* subset2 = mdat_excl->add_subsets();
  subset2->set_offset(8);
  subset2->set_length(4);

  std::optional<std::string> expected_digest = ComputeExpectedDigest(
      mdat,
      {{.op = BindingHasher::Chunk::Op::kInsertion,
        .offset = 0,
        .additional_data = Uint64Str(0)},
       {.op = BindingHasher::Chunk::Op::kExclusion, .offset = 4, .length = 4},
       {.op = BindingHasher::Chunk::Op::kExclusion, .offset = 8, .length = 4}});
  ASSERT_TRUE(expected_digest.has_value());

  riegeli::StringReader<> random_access_input(mdat);
  StatusBindingHasherTracker random_access_tracker;
  std::optional<std::string> random_access_digest =
      BmffBindingHasher(&assertion, &random_access_tracker)
          .Digest(random_access_input);
  ASSERT_TRUE(random_access_digest.has_value());
  EXPECT_THAT(random_access_tracker.status(), IsOk());
  EXPECT_EQ(*random_access_digest, *expected_digest);

  StreamingTestReader streaming_input(mdat);
  StatusBindingHasherTracker streaming_tracker;
  std::optional<std::string> streaming_digest =
      BmffBindingHasher(&assertion, &streaming_tracker).Digest(streaming_input);
  ASSERT_TRUE(streaming_digest.has_value());
  EXPECT_THAT(streaming_tracker.status(), IsOk());
  EXPECT_EQ(*streaming_digest, *expected_digest);
}

TEST(BmffBindingHasherTest,
     ContainerTrailingBytesAtEofHashedOnRandomAccessAndStreaming) {
  std::string name = Box("name", "test");
  std::string udta_trailing(4, '\0');
  std::string udta = Box("udta", absl::StrCat(name, udta_trailing));
  absl::string_view moov_trailing = "\x01\x02\x03";
  std::string moov = Box("moov", absl::StrCat(udta, moov_trailing));

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");

  std::optional<std::string> expected_digest =
      ComputeExpectedDigest(moov, {{.op = BindingHasher::Chunk::Op::kInsertion,
                                    .offset = 0,
                                    .additional_data = Uint64Str(0)}});
  ASSERT_TRUE(expected_digest.has_value());

  riegeli::StringReader<> random_access_input(moov);
  StatusBindingHasherTracker random_access_tracker;
  std::optional<std::string> random_access_digest =
      BmffBindingHasher(&assertion, &random_access_tracker)
          .Digest(random_access_input);
  ASSERT_TRUE(random_access_digest.has_value());
  EXPECT_THAT(random_access_tracker.status(), IsOk());
  EXPECT_EQ(*random_access_digest, *expected_digest);

  StreamingTestReader streaming_input(moov);
  StatusBindingHasherTracker streaming_tracker;
  std::optional<std::string> streaming_digest =
      BmffBindingHasher(&assertion, &streaming_tracker).Digest(streaming_input);
  ASSERT_TRUE(streaming_digest.has_value());
  EXPECT_THAT(streaming_tracker.status(), IsOk());
  EXPECT_EQ(*streaming_digest, *expected_digest);

  // Mutating trailing bytes inside either `moov` or nested `udta` must change
  // the digest on both random-access and streaming readers.
  std::string mutated_moov_trailing =
      Box("moov", absl::StrCat(udta, "\x09\x02\x03"));
  {
    riegeli::StringReader<> ra(mutated_moov_trailing);
    StatusBindingHasherTracker ra_tracker;
    auto ra_digest = BmffBindingHasher(&assertion, &ra_tracker).Digest(ra);
    ASSERT_TRUE(ra_digest.has_value());
    EXPECT_THAT(ra_tracker.status(), IsOk());
    EXPECT_NE(*ra_digest, *expected_digest);

    StreamingTestReader st(mutated_moov_trailing);
    StatusBindingHasherTracker st_tracker;
    auto st_digest = BmffBindingHasher(&assertion, &st_tracker).Digest(st);
    ASSERT_TRUE(st_digest.has_value());
    EXPECT_THAT(st_tracker.status(), IsOk());
    EXPECT_NE(*st_digest, *expected_digest);
  }

  std::string mutated_udta_trailing = Box(
      "moov",
      absl::StrCat(Box("udta", absl::StrCat(name, absl::string_view(
                                                      "\x09\x00\x00\x00", 4))),
                   moov_trailing));
  {
    riegeli::StringReader<> ra(mutated_udta_trailing);
    StatusBindingHasherTracker ra_tracker;
    auto ra_digest = BmffBindingHasher(&assertion, &ra_tracker).Digest(ra);
    ASSERT_TRUE(ra_digest.has_value());
    EXPECT_THAT(ra_tracker.status(), IsOk());
    EXPECT_NE(*ra_digest, *expected_digest);

    StreamingTestReader st(mutated_udta_trailing);
    StatusBindingHasherTracker st_tracker;
    auto st_digest = BmffBindingHasher(&assertion, &st_tracker).Digest(st);
    ASSERT_TRUE(st_digest.has_value());
    EXPECT_THAT(st_tracker.status(), IsOk());
    EXPECT_NE(*st_digest, *expected_digest);
  }
}

TEST(BmffBindingHasherTest,
     ContainerTrailingBytesBeforeNextBoxMatchesReference) {
  std::string udta =
      Box("udta", absl::StrCat(Box("name", "test"), std::string(4, '\0')));
  std::string hdlr =
      Box("hdlr", absl::StrCat(BoxVersion(0), BoxFlags(0), "hdlr_payload"));
  std::string mdia = Box("mdia", hdlr);
  std::string trak = Box("trak", absl::StrCat(mdia, "\xaa"));
  std::string moov =
      Box("moov", absl::StrCat(udta, trak, "\x01\x02\x03\x04\x05\x06\x07"));
  std::string mdat = Box("mdat", "video_frames_payload");
  std::string contents = absl::StrCat(moov, mdat);

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");

  std::optional<std::string> expected_digest = ComputeExpectedDigest(
      contents, {{.op = BindingHasher::Chunk::Op::kInsertion,
                  .offset = 0,
                  .additional_data = Uint64Str(0)},
                 {.op = BindingHasher::Chunk::Op::kInsertion,
                  .offset = moov.size(),
                  .additional_data = Uint64Str(moov.size())}});
  ASSERT_TRUE(expected_digest.has_value());

  riegeli::StringReader<> random_access_input(contents);
  StatusBindingHasherTracker random_access_tracker;
  std::optional<std::string> random_access_digest =
      BmffBindingHasher(&assertion, &random_access_tracker)
          .Digest(random_access_input);
  ASSERT_TRUE(random_access_digest.has_value());
  EXPECT_THAT(random_access_tracker.status(), IsOk());
  EXPECT_EQ(*random_access_digest, *expected_digest);

  StreamingTestReader streaming_input(contents);
  StatusBindingHasherTracker streaming_tracker;
  std::optional<std::string> streaming_digest =
      BmffBindingHasher(&assertion, &streaming_tracker).Digest(streaming_input);
  ASSERT_TRUE(streaming_digest.has_value());
  EXPECT_THAT(streaming_tracker.status(), IsOk());
  EXPECT_EQ(*streaming_digest, *expected_digest);

  std::string mutated_contents = absl::StrCat(
      Box("moov", absl::StrCat(udta, trak, "\x09\x02\x03\x04\x05\x06\x07")),
      mdat);
  {
    riegeli::StringReader<> ra(mutated_contents);
    StatusBindingHasherTracker ra_tracker;
    auto ra_digest = BmffBindingHasher(&assertion, &ra_tracker).Digest(ra);
    ASSERT_TRUE(ra_digest.has_value());
    EXPECT_THAT(ra_tracker.status(), IsOk());
    EXPECT_NE(*ra_digest, *expected_digest);

    StreamingTestReader st(mutated_contents);
    StatusBindingHasherTracker st_tracker;
    auto st_digest = BmffBindingHasher(&assertion, &st_tracker).Digest(st);
    ASSERT_TRUE(st_digest.has_value());
    EXPECT_THAT(st_tracker.status(), IsOk());
    EXPECT_NE(*st_digest, *expected_digest);
  }
}

TEST(BmffBindingHasherTest,
     ContainerSubsetExclusionSpanningHeaderAndTrailingBytes) {
  std::string mvhd =
      Box("mvhd", absl::StrCat(BoxVersion(0), BoxFlags(0), "mvhd_payload"));
  // `moov` layout: [0, 8) header, [8, 32) `mvhd`, [32, 36) trailing "1234".
  std::string moov = Box("moov", absl::StrCat(mvhd, "1234"));
  std::string mdat = Box("mdat", "video_frames_payload");
  std::string contents = absl::StrCat(moov, mdat);

  BmffBasedHashAssertion assertion;
  assertion.set_alg("sha256");
  auto* moov_excl = assertion.add_exclusions();
  moov_excl->set_xpath("/moov");
  auto* subset1 = moov_excl->add_subsets();
  subset1->set_offset(4);
  subset1->set_length(8);
  auto* subset2 = moov_excl->add_subsets();
  subset2->set_offset(30);
  subset2->set_length(4);

  std::optional<std::string> expected_digest = ComputeExpectedDigest(
      contents,
      {{.op = BindingHasher::Chunk::Op::kInsertion,
        .offset = 0,
        .additional_data = Uint64Str(0)},
       {.op = BindingHasher::Chunk::Op::kExclusion, .offset = 4, .length = 8},
       {.op = BindingHasher::Chunk::Op::kExclusion, .offset = 30, .length = 4},
       {.op = BindingHasher::Chunk::Op::kInsertion,
        .offset = moov.size(),
        .additional_data = Uint64Str(moov.size())}});
  ASSERT_TRUE(expected_digest.has_value());

  riegeli::StringReader<> random_access_input(contents);
  StatusBindingHasherTracker random_access_tracker;
  std::optional<std::string> random_access_digest =
      BmffBindingHasher(&assertion, &random_access_tracker)
          .Digest(random_access_input);
  ASSERT_TRUE(random_access_digest.has_value());
  EXPECT_THAT(random_access_tracker.status(), IsOk());
  EXPECT_EQ(*random_access_digest, *expected_digest);

  StreamingTestReader streaming_input(contents);
  StatusBindingHasherTracker streaming_tracker;
  std::optional<std::string> streaming_digest =
      BmffBindingHasher(&assertion, &streaming_tracker).Digest(streaming_input);
  ASSERT_TRUE(streaming_digest.has_value());
  EXPECT_THAT(streaming_tracker.status(), IsOk());
  EXPECT_EQ(*streaming_digest, *expected_digest);
}
}  // namespace
}  // namespace credentio
