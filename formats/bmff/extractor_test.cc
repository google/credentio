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

#include "formats/bmff/extractor.h"

#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <vector>

#include "absl/log/check.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "constants/labels.h"
#include "formats/asset_box.h"
#include "formats/asset_byte_info.h"
#include "formats/bmff/test_utils.h"
#include "formats/byte_range.h"
#include "formats/extractor_result.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "jumbf/test_utils.h"
#include "riegeli/bytes/string_reader.h"
#include "testing/jumbf_utils.h"
#include "testing/test_string_utils.h"

namespace credentio {
namespace {

using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::credentio_testing::BadBox;
using ::credentio_testing::BigBox;
using ::credentio_testing::Box;
using ::credentio_testing::BoxFlags;
using ::credentio_testing::BoxVersion;
using ::credentio_testing::C2paBoxPayload;
using ::credentio_testing::C2paUuidBox;
using ::credentio_testing::ManifestBigBox;
using ::credentio_testing::ManifestBox;
using ::credentio_testing::Uint32Str;
using ::credentio_testing::Uint64Str;
using ::credentio_testing::UuidBoxPayload;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::Optional;

constexpr int64_t kMaxChunkBytes = 10 * 1024 * 1024;  // 2 MiB

std::string ManifestStoreWithBoxes(absl::Span<const absl::string_view> boxes) {
  return jumbf::EncodeSuperBox(kManifestStoreUuid, kManifestStoreLabel, boxes,
                               /*requestable=*/true);
}

std::string ManifestStorePayload(absl::Span<const absl::string_view> contents) {
  std::vector<std::string> boxes;
  std::vector<absl::string_view> box_views;
  boxes.reserve(contents.size());
  box_views.reserve(contents.size());
  for (absl::string_view content : contents) {
    boxes.push_back(jumbf::EncodeCborBox(content));
    box_views.push_back(boxes.back());
  }
  return ManifestStoreWithBoxes(box_views);
}

std::string UpdateManifestBox(absl::string_view label,
                              absl::string_view content) {
  return jumbf::EncodeSuperBox(kUpdateManifestUuid, label,
                               {jumbf::EncodeCborBox(content)},
                               /*requestable=*/true);
}

std::string StandardManifestBox(absl::string_view label,
                                absl::string_view content) {
  return jumbf::EncodeSuperBox(kStandardManifestUuid, label,
                               {jumbf::EncodeCborBox(content)},
                               /*requestable=*/true);
}

struct TestCase {
  std::string name;
  std::string contents;
  BmffExtractor::Options options = {};
  absl::StatusOr<ExtractorResult> result;
};

class ExtractorTest : public testing::TestWithParam<TestCase> {};

INSTANTIATE_TEST_SUITE_P(
    ExtractorTests, ExtractorTest,
    testing::ValuesIn({
        TestCase{
            .name = "EmptyContent",
            .contents = "",
            .result = absl::NotFoundError("No manifest store found"),
        },
        TestCase{
            .name = "C2paBox",
            .contents = absl::StrCat(Box("blah", "irrelevant content"),
                                     ManifestBox(/*merkle_offset=*/0, "foo")),
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 26, .length = 48}}},
        },
        TestCase{
            .name = "BigC2paBox",
            .contents = absl::StrCat(Box("blah", "irrelevant content"),
                                     ManifestBigBox(/*merkle_offset=*/0,
                                                    "foo")),
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 26, .length = 56}}},
        },
        TestCase{
            .name = "C2paBoxTooLarge",
            .contents = absl::StrCat(Box("blah", "irrelevant content"),
                                     ManifestBox(/*merkle_offset=*/0,
                                                 std::string(kMaxChunkBytes + 1,
                                                             'Z'))),
            .result = absl::NotFoundError("C2PA box is too large"),
        },
        TestCase{
            .name = "NoC2paBox",
            .contents = absl::StrCat(Box("blah", "irrelevant content"),
                                     Box("asdf", "more irrelevant content"),
                                     BigBox("zxcv", "whatever")),
            .result = absl::NotFoundError("No manifest store found"),
        },
        // --- Manifest box placement. ---
        TestCase{
            .name = "ManifestBetweenFtypAndMoov",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), C2paUuidBox("foo"),
                Box("moov", "movie metadata"), Box("mdat", "media data")),
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 16, .length = 48}}},
        },
        TestCase{
            .name = "ManifestBetweenFtypAndMdat",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), C2paUuidBox("foo"),
                Box("mdat", "media data"), Box("moov", "movie metadata")),
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 16, .length = 48}}},
        },
        TestCase{
            .name = "ManifestAfterFreeBeforeMoov",
            .contents = absl::StrCat(Box("ftyp", "isomisom"),
                                     Box("free", "padding"), C2paUuidBox("foo"),
                                     Box("moov", "movie metadata"),
                                     Box("mdat", "media data")),
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 31, .length = 48}}},
        },
        TestCase{
            .name = "ManifestWithoutFtyp",
            .contents = absl::StrCat(C2paUuidBox("foo"),
                                     Box("moov", "movie metadata"),
                                     Box("mdat", "media data")),
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 0, .length = 48}}},
        },
        TestCase{
            .name = "MerkleBoxAfterMdatIgnored",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), C2paUuidBox("foo"),
                Box("moov", "movie metadata"), Box("mdat", "media data"),
                Box("uuid", C2paBoxPayload("merkle", "merkle data"))),
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 16, .length = 48}}},
        },
        TestCase{
            .name = "UnknownC2paPurposeAfterMdatIgnored",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), C2paUuidBox("foo"),
                Box("mdat", "media data"), C2paUuidBox("bar", "unknown")),
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 16, .length = 48}}},
        },
        TestCase{
            .name = "NonC2paUuidBoxAfterMdatIgnored",
            .contents = absl::StrCat(Box("ftyp", "isomisom"),
                                     C2paUuidBox("foo"),
                                     Box("mdat", "media data"),
                                     Box("uuid", "abcdefghijklmnop data")),
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 16, .length = 48}}},
        },
        TestCase{
            .name = "ManifestBeforeFtyp",
            .contents = absl::StrCat(
                C2paUuidBox("foo"), Box("ftyp", "isomisom"),
                Box("moov", "movie metadata"), Box("mdat", "media data")),
            .result = absl::NotFoundError("manifest resides before ftyp"),
        },
        TestCase{
            .name = "ManifestAfterMoov",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), Box("moov", "movie metadata"),
                C2paUuidBox("foo"), Box("mdat", "media data")),
            .result = absl::NotFoundError("manifest resides after moov"),
        },
        TestCase{
            .name = "ManifestAfterMdat",
            .contents = absl::StrCat(Box("ftyp", "isomisom"),
                                     Box("mdat", "media data"),
                                     C2paUuidBox("foo")),
            .result = absl::NotFoundError("manifest resides after mdat"),
        },
        TestCase{
            .name = "ManifestBetweenMdatAndMoov",
            .contents =
                absl::StrCat(Box("ftyp", "isomisom"), Box("mdat", "media data"),
                             C2paUuidBox("foo"), Box("moov", "movie metadata")),
            .result = absl::NotFoundError("manifest resides after mdat"),
        },
        TestCase{
            .name = "ManifestAfterMoovWithoutFtyp",
            .contents = absl::StrCat(Box("moov", "movie metadata"),
                                     C2paUuidBox("foo")),
            .result = absl::NotFoundError("manifest resides after moov"),
        },

        // --- Manifest box adjacent to moov (C2PA v2.5+). ---
        // A manifest directly before or after moov is accepted in C2PA v2.5+,
        // even if it follows mdat.
        TestCase{
            .name = "ManifestDirectlyAfterMoov",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), Box("moov", "movie metadata"),
                C2paUuidBox("foo"), Box("mdat", "media data")),
            .options = {.allow_manifest_adjacent_to_moov = true},
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 38, .length = 48}}},
        },
        TestCase{
            .name = "ManifestDirectlyAfterMoovAfterMdat",
            .contents =
                absl::StrCat(Box("ftyp", "isomisom"), Box("mdat", "media data"),
                             Box("moov", "movie metadata"), C2paUuidBox("foo")),
            .options = {.allow_manifest_adjacent_to_moov = true},
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 56, .length = 48}}},
        },
        TestCase{
            .name = "ManifestDirectlyBeforeMoovAfterMdat",
            .contents =
                absl::StrCat(Box("ftyp", "isomisom"), Box("mdat", "media data"),
                             C2paUuidBox("foo"), Box("moov", "movie metadata")),
            .options = {.allow_manifest_adjacent_to_moov = true},
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 34, .length = 48}}},
        },
        TestCase{
            .name = "ManifestDirectlyAfterMoovWithoutFtyp",
            .contents = absl::StrCat(Box("moov", "movie metadata"),
                                     C2paUuidBox("foo")),
            .options = {.allow_manifest_adjacent_to_moov = true},
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 22, .length = 48}}},
        },
        TestCase{
            .name = "ManifestAfterMoovNotAdjacent",
            .contents = absl::StrCat(Box("ftyp", "isomisom"),
                                     Box("moov", "movie metadata"),
                                     Box("free", "padding"), C2paUuidBox("foo"),
                                     Box("mdat", "media data")),
            .options = {.allow_manifest_adjacent_to_moov = true},
            .result = absl::NotFoundError(
                "manifest resides after moov but is not adjacent to it"),
        },
        TestCase{
            .name = "ManifestAfterMoovAndMdat",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), Box("moov", "movie metadata"),
                Box("mdat", "media data"), C2paUuidBox("foo")),
            .options = {.allow_manifest_adjacent_to_moov = true},
            .result = absl::NotFoundError(
                "manifest resides after moov but is not adjacent to it"),
        },
        TestCase{
            .name = "ManifestAfterMdatNotAdjacentToMoov",
            .contents = absl::StrCat(Box("ftyp", "isomisom"),
                                     Box("mdat", "media data"),
                                     C2paUuidBox("foo"), Box("free", "padding"),
                                     Box("moov", "movie metadata")),
            .options = {.allow_manifest_adjacent_to_moov = true},
            .result = absl::NotFoundError("manifest resides after mdat"),
        },

        // --- Whole-file scanning. ---
        TestCase{
            .name = "SecondManifestAfterMdat",
            .contents =
                absl::StrCat(Box("ftyp", "isomisom"), C2paUuidBox("foo"),
                             Box("mdat", "media data"), C2paUuidBox("bar")),
            .result = absl::NotFoundError("multiple manifest boxes found"),
        },
        TestCase{
            .name = "TruncatedBoxAfterMdat",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), C2paUuidBox("foo"),
                Box("mdat", "media data"), BadBox("free", "padding", 16)),
            .result = absl::NotFoundError("truncated BMFF box"),
        },
        TestCase{
            .name = "MalformedC2paBoxAfterMoov",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), C2paUuidBox("foo"),
                Box("moov", "movie metadata"),
                Box("uuid", UuidBoxPayload(kC2paBmffBoxUuid, BoxVersion(1),
                                           BoxFlags(0), ""))),
            .result = absl::NotFoundError("unsupported C2PA box version"),
        },

        // --- Manifest payload bounds. ---
        TestCase{
            .name = "EmptyManifestPayload",
            .contents = absl::StrCat(Box("ftyp", "isomisom"), C2paUuidBox(""),
                                     Box("mdat", "media data")),
            .result = absl::NotFoundError("manifest store is empty"),
        },
        // Regression: a manifest box too small for its merkle offset followed
        // by another box used to underflow the payload size.
        TestCase{
            .name = "ManifestTooSmallForMerkleOffsetFollowedByBox",
            .contents = absl::StrCat(Box("uuid",
                                         C2paBoxPayload("manifest", "abc")),
                                     Box("mdat", "media data")),
            .result = absl::NotFoundError("kUnexpectedEof"),
        },

        // --- Manifest vs. original/update coexistence. ---
        TestCase{
            .name = "ManifestAndOriginalCoexist",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), C2paUuidBox("foo"),
                C2paUuidBox("bar", "original"), Box("mdat", "media data")),
            .result = absl::NotFoundError(
                "manifest and original/update boxes cannot coexist"),
        },
        TestCase{
            .name = "ManifestAndUpdateCoexist",
            .contents =
                absl::StrCat(Box("ftyp", "isomisom"), C2paUuidBox("foo"),
                             Box("mdat", "media data"),
                             Box("uuid", C2paBoxPayload("update", "bar"))),
            .result = absl::NotFoundError(
                "manifest and original/update boxes cannot coexist"),
        },
        TestCase{
            .name = "ManifestOriginalAndUpdateCoexist",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), C2paUuidBox("foo", "original"),
                C2paUuidBox("bar"), Box("mdat", "media data"),
                Box("uuid", C2paBoxPayload("update", "baz"))),
            .result = absl::NotFoundError(
                "manifest and original/update boxes cannot coexist"),
        },

        // --- Original + update boxes. ---
        TestCase{
            .name = "OriginalAndUpdate",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"),
                C2paUuidBox(ManifestStorePayload({"orig"}), "original"),
                Box("moov", "movie metadata"), Box("mdat", "media data"),
                Box("uuid",
                    C2paBoxPayload("update",
                                   ManifestStoreWithBoxes(
                                       {UpdateManifestBox("upd", "upd")})))),
            .result = ExtractorResult{
                .manifest_store =
                    ManifestStoreWithBoxes({jumbf::EncodeCborBox("orig"),
                                            UpdateManifestBox("upd", "upd")}),
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 16, .length = 95}}},
        },
        TestCase{
            .name = "OriginalAndMultipleUpdateManifests",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"),
                C2paUuidBox(ManifestStorePayload({"orig"}), "original"),
                Box("mdat", "media data"),
                Box("uuid",
                    C2paBoxPayload("update",
                                   ManifestStoreWithBoxes(
                                       {UpdateManifestBox("upd1", "upd1"),
                                        UpdateManifestBox("upd2", "upd2")})))),
            .result = ExtractorResult{
                .manifest_store =
                    ManifestStoreWithBoxes({jumbf::EncodeCborBox("orig"),
                                            UpdateManifestBox("upd1", "upd1"),
                                            UpdateManifestBox("upd2", "upd2")}),
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 16, .length = 95}}},
        },
        TestCase{
            .name = "OriginalDirectlyFollowedByUpdate",
            .contents = absl::StrCat(
                C2paUuidBox(ManifestStorePayload({"orig"}), "original"),
                Box("uuid",
                    C2paBoxPayload("update",
                                   ManifestStoreWithBoxes(
                                       {UpdateManifestBox("upd", "upd")})))),
            .result = ExtractorResult{
                .manifest_store =
                    ManifestStoreWithBoxes({jumbf::EncodeCborBox("orig"),
                                            UpdateManifestBox("upd", "upd")}),
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 0, .length = 95}}},
        },
        TestCase{
            .name = "OriginalAndBigBoxUpdate",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"),
                C2paUuidBox(ManifestStorePayload({"orig"}), "original"),
                Box("mdat", "media data"),
                BigBox("uuid",
                       C2paBoxPayload("update",
                                      ManifestStoreWithBoxes(
                                          {UpdateManifestBox("upd", "upd")})))),
            .result = ExtractorResult{
                .manifest_store =
                    ManifestStoreWithBoxes({jumbf::EncodeCborBox("orig"),
                                            UpdateManifestBox("upd", "upd")}),
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 16, .length = 95}}},
        },
        TestCase{
            .name = "UpdateContainsStandardManifest",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"),
                C2paUuidBox(ManifestStorePayload({"orig"}), "original"),
                Box("mdat", "media data"),
                Box("uuid",
                    C2paBoxPayload("update",
                                   ManifestStoreWithBoxes(
                                       {StandardManifestBox("std", "std")})))),
            .result = absl::NotFoundError(
                "update box must contain only update manifests"),
        },
        TestCase{
            .name = "UpdateContainsNonSuperBox",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"),
                C2paUuidBox(ManifestStorePayload({"orig"}), "original"),
                Box("mdat", "media data"),
                Box("uuid",
                    C2paBoxPayload("update", ManifestStorePayload({"upd"})))),
            .result = absl::NotFoundError(
                "update box must contain only update manifests"),
        },
        TestCase{
            .name = "UpdateContainsMixedManifests",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"),
                C2paUuidBox(ManifestStorePayload({"orig"}), "original"),
                Box("mdat", "media data"),
                Box("uuid",
                    C2paBoxPayload("update",
                                   ManifestStoreWithBoxes(
                                       {UpdateManifestBox("upd", "upd"),
                                        StandardManifestBox("std", "std")})))),
            .result = absl::NotFoundError(
                "update box must contain only update manifests"),
        },
        TestCase{
            .name = "EmptyOriginalPayload",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), C2paUuidBox("", "original"),
                Box("mdat", "media data"),
                Box("uuid",
                    C2paBoxPayload("update",
                                   ManifestStoreWithBoxes(
                                       {UpdateManifestBox("upd", "upd")})))),
            .result = absl::NotFoundError("manifest store is empty"),
        },
        TestCase{
            .name = "EmptyUpdatePayload",
            .contents = absl::StrCat(Box("ftyp", "isomisom"),
                                     C2paUuidBox(ManifestStorePayload({"orig"}),
                                                 "original"),
                                     Box("mdat", "media data"),
                                     Box("uuid", C2paBoxPayload("update", ""))),
            .result = absl::NotFoundError("update manifest store is empty"),
        },
        TestCase{
            .name = "MalformedOriginalJumbf",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), C2paUuidBox("not jumbf", "original"),
                Box("mdat", "media data"),
                Box("uuid",
                    C2paBoxPayload("update",
                                   ManifestStoreWithBoxes(
                                       {UpdateManifestBox("upd", "upd")})))),
            .result = absl::NotFoundError("cannot unwrap super box"),
        },
        TestCase{
            .name = "MalformedUpdateJumbf",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"),
                C2paUuidBox(ManifestStorePayload({"orig"}), "original"),
                Box("mdat", "media data"),
                Box("uuid", C2paBoxPayload("update", "not jumbf"))),
            .result = absl::NotFoundError("cannot unwrap super box"),
        },
        TestCase{
            .name = "MismatchedOriginalAndUpdateDescriptions",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"),
                C2paUuidBox(ManifestStorePayload({"orig"}), "original"),
                Box("mdat", "media data"),
                Box("uuid", C2paBoxPayload(
                                "update", jumbf::EncodeSuperBox(
                                              kManifestStoreUuid, "other_label",
                                              {UpdateManifestBox("upd", "upd")},
                                              /*requestable=*/true)))),
            .result = absl::NotFoundError("description boxes do not match"),
        },
        TestCase{
            .name = "OriginalWithoutUpdate",
            .contents = absl::StrCat(Box("ftyp", "isomisom"),
                                     C2paUuidBox("orig", "original"),
                                     Box("mdat", "media data")),
            .result = absl::NotFoundError("No manifest store found"),
        },
        TestCase{
            .name = "UpdateWithoutOriginal",
            .contents =
                absl::StrCat(Box("ftyp", "isomisom"), Box("mdat", "media data"),
                             Box("uuid", C2paBoxPayload("update", "upd"))),
            .result = absl::NotFoundError("No manifest store found"),
        },
        TestCase{
            .name = "UpdateNotLastBox",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), C2paUuidBox("orig", "original"),
                Box("mdat", "media data"),
                Box("uuid", C2paBoxPayload("update", "upd")),
                Box("free", "padding")),
            .result = absl::NotFoundError("update is not the last box"),
        },
        TestCase{
            .name = "OriginalBeforeFtyp",
            .contents =
                absl::StrCat(C2paUuidBox("orig", "original"),
                             Box("ftyp", "isomisom"), Box("mdat", "media data"),
                             Box("uuid", C2paBoxPayload("update", "upd"))),
            .result = absl::NotFoundError("original resides before ftyp"),
        },
        TestCase{
            .name = "OriginalAfterMoov",
            .contents = absl::StrCat(
                Box("ftyp", "isomisom"), Box("moov", "movie metadata"),
                Box("free", "padding"), C2paUuidBox("orig", "original"),
                Box("uuid", C2paBoxPayload("update", "upd"))),
            .result = absl::NotFoundError("original resides after moov"),
        },
        TestCase{
            .name = "OriginalAfterMdat",
            .contents =
                absl::StrCat(Box("ftyp", "isomisom"), Box("mdat", "media data"),
                             C2paUuidBox("orig", "original"),
                             Box("uuid", C2paBoxPayload("update", "upd"))),
            .result = absl::NotFoundError("original resides after mdat"),
        },
        TestCase{
            .name = "MultipleOriginalBoxes",
            .contents = absl::StrCat(
                C2paUuidBox("a", "original"), C2paUuidBox("b", "original"),
                Box("uuid", C2paBoxPayload("update", "upd"))),
            .result = absl::NotFoundError("multiple original boxes found"),
        },
        TestCase{
            .name = "MultipleUpdateBoxes",
            .contents = absl::StrCat(C2paUuidBox("orig", "original"),
                                     Box("uuid", C2paBoxPayload("update", "a")),
                                     Box("uuid",
                                         C2paBoxPayload("update", "b"))),
            .result = absl::NotFoundError("multiple update boxes found"),
        },
        TestCase{
            // Quoting
            // https://spec.c2pa.org/specifications/specifications/2.4/specs/C2PA_Specification.html#_embedded_2:
            // "If there are multiple C2PA Manifest Stores embedded in an asset,
            // they shall all be considered as invalid and the validation should
            // treat this as if no manifests were located."
            .name = "MultipleC2paBoxesIgnored",
            .contents = absl::StrCat(ManifestBox(/*merkle_offset=*/0, "foo"),
                                     ManifestBox(/*merkle_offset=*/0, "bar")),
            .result = absl::NotFoundError("multiple manifest boxes found"),
        },
        TestCase{
            .name = "NonC2paUuidBoxIgnored",
            .contents = absl::StrCat(Box("uuid",
                                         "abcdefghijklmnop not a C2PA box"),
                                     ManifestBox(/*merkle_offset=*/0, "foo")),
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 39, .length = 48}}},
        },
        TestCase{
            .name = "TruncatedBoxHeader",
            .contents = "abcdefg",
            .result = absl::NotFoundError("No manifest store found"),
        },
        TestCase{
            .name = "TruncatedBoxPayload",
            .contents = []() {
              std::string contents = Box("asdf", "payload");
              contents.resize(contents.size() - 1);
              return contents;
            }(),
            .result = absl::NotFoundError("truncated BMFF box"),
        },
        TestCase{
            .name = "TruncatedBoxPayloadHugeSize",
            .contents = absl::StrCat(
                Uint32Str(1), "asdf",
                Uint64Str(std::numeric_limits<int64_t>::max()), "payload"),
            .result = absl::NotFoundError("truncated BMFF box"),
        },
        TestCase{
            .name = "ShortUuidBox",
            .contents = Box("uuid", "foo"),
            .result = absl::NotFoundError("kUnexpectedEof"),
        },
        TestCase{
            .name = "InvalidBoxSize",
            .contents = absl::StrCat(Uint32Str(2), "asdf", "payload"),
            .result = absl::NotFoundError("kInvalidData"),
        },
        TestCase{
            .name = "InvalidBigBoxSize",
            .contents = absl::StrCat(Uint32Str(1), "asdf", Uint64Str(15),
                                     "payload"),
            .result = absl::NotFoundError("No manifest store found"),
        },
        TestCase{
            .name = "InvalidVersion",
            .contents = Box("uuid",
                            UuidBoxPayload(kC2paBmffBoxUuid, BoxVersion(1),
                                           BoxFlags(0), "")),
            .result = absl::NotFoundError("unsupported C2PA box version"),
        },
        TestCase{
            .name = "InvalidFlags",
            .contents = Box("uuid",
                            UuidBoxPayload(kC2paBmffBoxUuid, BoxVersion(0),
                                           BoxFlags(1), "")),
            .result = absl::NotFoundError("unsupported C2PA box flags"),
        },
        TestCase{
            .name = "NonManifestC2paBoxIgnored",
            .contents = absl::StrCat(
                Box("uuid", C2paBoxPayload("merkle", "ignored data")),
                ManifestBox(/*merkle_offset=*/0, "foo")),
            .result = ExtractorResult{
                .manifest_store = "foo",
                .asset_byte_info = {.manifest_store_box_location = ByteRange{
                                        .offset = 47, .length = 48}}},
        },
        TestCase{
            // Not enough bytes for the merkle offset.
            .name = "TruncatedManifestBox",
            .contents = Box("uuid", C2paBoxPayload("manifest", "asdfjkl")),
            .result = absl::NotFoundError("kUnexpectedEof"),
        },
    }),
    [](const testing::TestParamInfo<ExtractorTest::ParamType>& info) {
      return info.param.name;
    });

TEST_P(ExtractorTest, ExtractManifestStore) {
  riegeli::StringReader<> input(GetParam().contents);
  absl::StatusOr<std::string> result =
      BmffExtractor(GetParam().options).ExtractManifestStore(input);

  absl::StatusOr<ExtractorResult> expected_result = GetParam().result;
  if (expected_result.ok()) {
    ABSL_ASSERT_OK(result);
    EXPECT_THAT(*result, Eq(expected_result->manifest_store));
  } else {
    EXPECT_THAT(result,
                StatusIs(expected_result.status().code(),
                         HasSubstr(expected_result.status().message())));
  }
}

TEST_P(ExtractorTest, ExtractWorksWhenPrefixPadded) {
  std::string contents = "padding" + GetParam().contents;
  riegeli::StringReader<> input(contents);

  ASSERT_TRUE(input.Seek(7));
  absl::StatusOr<std::string> result =
      BmffExtractor(GetParam().options).ExtractManifestStore(input);

  absl::StatusOr<ExtractorResult> expected_result = GetParam().result;
  if (expected_result.ok()) {
    ABSL_ASSERT_OK(result);
    EXPECT_THAT(*result, Eq(expected_result->manifest_store));
  } else {
    EXPECT_THAT(result,
                StatusIs(expected_result.status().code(),
                         HasSubstr(expected_result.status().message())));
  }
}

TEST_P(ExtractorTest, ExtractManifestStoreLocation) {
  riegeli::StringReader<> input(GetParam().contents);
  absl::StatusOr<std::optional<ByteRange>> result =
      BmffExtractor(GetParam().options)
          .ExtractManifestStoreLocation(input, /*options=*/{});

  absl::StatusOr<ExtractorResult> expected_result = GetParam().result;
  if (expected_result.ok()) {
    ABSL_ASSERT_OK(result);
    EXPECT_THAT(
        *result,
        Eq(expected_result->asset_byte_info.manifest_store_box_location));
  } else {
    EXPECT_THAT(result,
                StatusIs(expected_result.status().code(),
                         HasSubstr(expected_result.status().message())));
  }
}

TEST_P(ExtractorTest, ExtractBoxes) {
  riegeli::StringReader<> input(GetParam().contents);
  absl::StatusOr<std::vector<AssetBox>> result =
      BmffExtractor(GetParam().options).ExtractBoxes(input, /*options=*/{});

  // BMFF does not have a concept of boxes, calling this method should always
  // fail.
  EXPECT_THAT(result, StatusIs(absl::StatusCode::kUnimplemented,
                               "BMFF does not have a concept of boxes"));
}

TEST(BmffExtractorTest, IsManifestStore) {
  EXPECT_TRUE(BmffExtractor().MightBeC2paManifestStore(
      CreateStartOfManifestStorePayload()));
}

TEST(BmffExtractorTest, EndOffsetIsIgnored) {
  const std::string contents = absl::StrCat(
      Box("ftyp", "isomisom"), C2paUuidBox("foo"), Box("mdat", "media data"));
  riegeli::StringReader<> input(contents);

  EXPECT_THAT(
      BmffExtractor().ExtractManifestStoreLocation(
          input, {.end_offset = static_cast<int64_t>(contents.size() - 1)}),
      IsOkAndHolds(Optional(Eq(ByteRange{.offset = 16, .length = 48}))));
}

TEST(BmffExtractorTest, LocationReturnsNulloptWhenC2paNotRequired) {
  const std::string contents = absl::StrCat(
      Box("ftyp", "isomisom"), Box("mdat", "media data"), C2paUuidBox("foo"));
  riegeli::StringReader<> input(contents);

  EXPECT_THAT(BmffExtractor().ExtractManifestStoreLocation(
                  input, {.requires_c2pa = false}),
              IsOkAndHolds(Eq(std::nullopt)));
}

}  // namespace
}  // namespace credentio
