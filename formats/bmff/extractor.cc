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
#include <optional>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/escaping.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/substitute.h"
#include "constants/labels.h"
#include "formats/bmff/box_header.h"
#include "formats/byte_range.h"
#include "jumbf/box.h"
#include "jumbf/parse.h"
#include "jumbf/utils.h"
#include "riegeli/bytes/reader.h"

namespace credentio {
namespace {

constexpr absl::string_view kZeroFlags("\x00\x00\x00", 3);
constexpr uint64_t kMaxPayloadSize = 1024 * 1024 * 10;  // 10 MiB
constexpr uint64_t kNullTerminatorSize = 1;
constexpr uint64_t kMerkleOffsetSize = sizeof(uint64_t);

struct Result {
  ByteRange location;
  std::string manifest;
};

// The first ftyp, moov and mdat boxes, and the C2PA boxes of each purpose,
// found among the top-level boxes of a BMFF file.
struct BmffC2paBoxLocations {
  std::optional<BmffBoxHeader> ftyp_box;
  std::optional<BmffBoxHeader> moov_box;
  std::optional<BmffBoxHeader> mdat_box;

  std::optional<BmffBoxHeader> manifest;
  std::optional<BmffBoxHeader> original;
  std::optional<BmffBoxHeader> update;
};

// Validates that a "manifest" or "original" box is located after the `ftyp` box
// and either before the first `moov` and `mdat` boxes or, when
// `allow_adjacent_to_moov` is true, directly adjacent to (immediately before or
// after) the `moov` box, regardless of `mdat`. All boxes are top-level boxes,
// so they never overlap and comparing start offsets is sufficient.
absl::Status ValidateManifestLocation(const BmffC2paBoxLocations& boxes,
                                      const BmffBoxHeader& box,
                                      bool allow_adjacent_to_moov) {
  // Box must be after ftyp.
  if (boxes.ftyp_box.has_value() && boxes.ftyp_box->start > box.start) {
    return absl::NotFoundError(absl::StrCat(
        "No manifest store found; ", box.purpose, " resides before ftyp"));
  }
  if (boxes.moov_box.has_value()) {
    if (allow_adjacent_to_moov) {
      // Box may be directly adjacent to moov, regardless of mdat.
      if ((box.start + box.box_size) == boxes.moov_box->start ||
          box.start == (boxes.moov_box->start + boxes.moov_box->box_size)) {
        return absl::OkStatus();
      }
      // Otherwise, box must be before moov.
      if (box.start > boxes.moov_box->start) {
        return absl::NotFoundError(
            absl::StrCat("No manifest store found; ", box.purpose,
                         " resides after moov but is not adjacent to it"));
      }
    } else if (boxes.moov_box->start < box.start) {
      return absl::NotFoundError(absl::StrCat(
          "No manifest store found; ", box.purpose, " resides after moov"));
    }
  }
  // Box must be before mdat.
  if (boxes.mdat_box.has_value() && boxes.mdat_box->start < box.start) {
    return absl::NotFoundError(absl::StrCat(
        "No manifest store found; ", box.purpose, " resides after mdat"));
  }
  return absl::OkStatus();
}

// Validates that an "update" box is the last box before `end_offset`.
absl::Status ValidateUpdateLocation(const BmffBoxHeader& box,
                                    uint64_t end_offset) {
  if ((box.start + box.box_size) != end_offset) {
    return absl::NotFoundError(
        "No manifest store found; update is not the last box");
  }
  return absl::OkStatus();
}

// Validates that an "update" C2PA box payload is a JUMBF SuperBox containing
// only update manifest SuperBoxes (`kUpdateManifestUuid`), per C2PA 2.4
// Section A.5.3.
absl::Status ValidateUpdateManifests(absl::string_view update_payload) {
  absl::string_view view = update_payload;
  absl::StatusOr<jumbf::SuperBox> update_store = jumbf::ConsumeSuperBox(
      &view, /*recursion_limit=*/1, /*allow_implicit_length=*/false);
  if (!update_store.ok()) {
    return absl::NotFoundError(
        absl::StrCat("No manifest store found; failed to parse update box: ",
                     update_store.status().message()));
  }
  if (update_store->contents.empty()) {
    return absl::NotFoundError(
        "No manifest store found; update manifest store is empty");
  }
  for (const jumbf::ContentBox& child : update_store->contents) {
    if (!child.Holds<jumbf::SuperBox>() ||
        child.Get<jumbf::SuperBox>().description.type_uuid !=
            kUpdateManifestUuid) {
      return absl::NotFoundError(
          "No manifest store found; update box must contain only update "
          "manifests");
    }
  }
  return absl::OkStatus();
}

// Reads the payload of a "manifest", "original" or "update" C2PA box. Each of
// these boxes is laid out as:
//   [header][version/flags][purpose\0][merkle_offset][payload]
// where `merkle_offset` is 8 bytes, and is absent for "update" boxes.
// `box` must have been validated to lie within the input.
absl::StatusOr<std::string> ReadC2paBoxPayload(riegeli::Reader& input,
                                               const BmffBoxHeader& box) {
  const uint64_t box_end = box.start + box.box_size;
  // Unlike other C2PA boxes, "update" boxes have no merkle offset field.
  const uint64_t merkle_offset_size =
      box.purpose == "update" ? 0 : kMerkleOffsetSize;
  const uint64_t payload_start =
      box.start + box.header_size + box.version_and_flags_size +
      box.purpose.size() + kNullTerminatorSize + merkle_offset_size;
  // Guard against boxes too small to hold the purpose and merkle offset, which
  // would otherwise underflow `payload_size` below.
  if (payload_start > box_end) {
    return absl::NotFoundError(
        "No manifest store found; kUnexpectedEof; C2PA box too small for "
        "merkle offset");
  }
  if (!input.Seek(payload_start)) {
    return input.StatusOrAnnotate(
        absl::NotFoundError("No manifest store found; kUnexpectedEof; failed "
                            "to seek to C2PA payload"));
  }
  const uint64_t payload_size = box_end - payload_start;
  if (payload_size > kMaxPayloadSize) {
    return absl::NotFoundError(
        absl::Substitute("No manifest store found; BMFF C2PA box is too large "
                         "to extract ($0 > $1)",
                         payload_size, kMaxPayloadSize));
  }

  std::string payload;
  if (!input.Read(payload_size, payload)) {
    return input.StatusOrAnnotate(absl::NotFoundError(
        "No manifest store found; failed to read C2PA box payload"));
  }
  return payload;
}

absl::Status RecordHeadersForC2pa(const BmffBoxHeader& header,
                                  BmffC2paBoxLocations& c2pa_boxes) {
  if (header.type == "ftyp") {
    c2pa_boxes.ftyp_box = header;
    return absl::OkStatus();
  }

  if (header.type == "mdat") {
    if (!c2pa_boxes.mdat_box.has_value()) {
      c2pa_boxes.mdat_box = header;
    }
    return absl::OkStatus();
  }

  if (header.type == "moov") {
    if (!c2pa_boxes.moov_box.has_value()) {
      c2pa_boxes.moov_box = header;
    }
    return absl::OkStatus();
  }

  if (header.type == "uuid" && header.user_type == kC2paBmffBoxUuid) {
    if (header.version != 0) {
      return absl::InvalidArgumentError(absl::Substitute(
          "unsupported C2PA box version ($0)", header.version));
    }
    if (header.flags != kZeroFlags) {
      return absl::InvalidArgumentError(
          absl::Substitute("unsupported C2PA box flags ($0)",
                           absl::BytesToHexString(header.flags)));
    }
    if (header.purpose.empty()) {
      return absl::DataLossError("kUnexpectedEof");
    }
    if (header.purpose == "manifest") {
      if (c2pa_boxes.manifest.has_value()) {
        return absl::NotFoundError("multiple manifest boxes found");
      }
      c2pa_boxes.manifest = header;
      return absl::OkStatus();
    }
    if (header.purpose == "original") {
      if (c2pa_boxes.original.has_value()) {
        return absl::NotFoundError("multiple original boxes found");
      }
      c2pa_boxes.original = header;
      return absl::OkStatus();
    }
    if (header.purpose == "update") {
      if (c2pa_boxes.update.has_value()) {
        return absl::NotFoundError("multiple update boxes found");
      }
      c2pa_boxes.update = header;
      return absl::OkStatus();
    }
    return absl::OkStatus();
  }

  return absl::OkStatus();
}

absl::StatusOr<Result> ValidateLocationAndExtractManifest(
    riegeli::Reader& input, const BmffC2paBoxLocations& c2pa_boxes,
    uint64_t end_offset, const BmffExtractor::Options& options) {
  if (!c2pa_boxes.manifest.has_value() && !c2pa_boxes.original.has_value() &&
      !c2pa_boxes.update.has_value()) {
    return absl::NotFoundError("No manifest store found");
  }

  if (c2pa_boxes.manifest.has_value() &&
      (c2pa_boxes.original.has_value() || c2pa_boxes.update.has_value())) {
    return absl::NotFoundError(
        "No manifest store found; manifest and original/update boxes cannot "
        "coexist");
  }

  if (!c2pa_boxes.manifest.has_value() &&
      (c2pa_boxes.original.has_value() != c2pa_boxes.update.has_value())) {
    return absl::NotFoundError(
        "No manifest store found; original and update boxes must coexist");
  }

  const BmffBoxHeader& manifest_box = c2pa_boxes.manifest.has_value()
                                          ? *c2pa_boxes.manifest
                                          : *c2pa_boxes.original;

  ABSL_RETURN_IF_ERROR(ValidateManifestLocation(
      c2pa_boxes, manifest_box, options.allow_manifest_adjacent_to_moov));

  ABSL_ASSIGN_OR_RETURN(auto manifest, ReadC2paBoxPayload(input, manifest_box));
  if (manifest.empty()) {
    return absl::NotFoundError(
        "No manifest store found; manifest store is empty");
  }

  if (c2pa_boxes.update.has_value()) {
    ABSL_RETURN_IF_ERROR(
        ValidateUpdateLocation(*c2pa_boxes.update, end_offset));

    ABSL_ASSIGN_OR_RETURN(auto update,
                          ReadC2paBoxPayload(input, *c2pa_boxes.update));
    if (update.empty()) {
      return absl::NotFoundError(
          "No manifest store found; update manifest store is empty");
    }
    ABSL_RETURN_IF_ERROR(ValidateUpdateManifests(update));
    auto merged_manifest = jumbf::MergeSuperBoxes({manifest, update});
    if (!merged_manifest.ok()) {
      return absl::NotFoundError(
          absl::StrCat("No manifest store found; failed to merge manifest and "
                       "update boxes: ",
                       merged_manifest.status().message()));
    }
    manifest = std::move(*merged_manifest);
  }

  return Result{.location = {.offset = manifest_box.start,
                             .length = manifest_box.box_size},
                .manifest = std::move(manifest)};
}

absl::StatusOr<Result> ExtractManifest(riegeli::Reader& input,
                                       const BmffExtractor::Options& options) {
  BmffC2paBoxLocations c2pa_boxes;
  auto status = IterateOverBmffBoxes(
      input,
      [&input,
       &c2pa_boxes](const BmffBoxHeader& header) -> absl::StatusOr<bool> {
        uint64_t box_end = header.start + header.box_size;

        ABSL_RETURN_IF_ERROR(RecordHeadersForC2pa(header, c2pa_boxes));

        if (!input.Seek(box_end)) {
          return input.StatusOrAnnotate(
              absl::InternalError("failed to seek to the end of the atom"));
        }
        return true;  // Continue
      });
  if (!status.ok()) {
    return absl::NotFoundError(
        absl::StrCat("No manifest store found; ", status.message()));
  }

  return ValidateLocationAndExtractManifest(input, c2pa_boxes, input.pos(),
                                            options);
}

}  // namespace

absl::StatusOr<std::string> BmffExtractor::ExtractManifestStore(
    riegeli::Reader& input) const {
  ABSL_ASSIGN_OR_RETURN(auto result, ExtractManifest(input, options_));
  return result.manifest;
}

absl::StatusOr<std::optional<ByteRange>>
BmffExtractor::ExtractManifestStoreLocation(riegeli::Reader& input,
                                            ExtractOptions options) const {
  auto result = ExtractManifest(input, options_);
  if (!result.ok()) {
    if (options.requires_c2pa) {
      return result.status();
    }
    return std::nullopt;
  }
  return (*result).location;
}

bool BmffExtractor::MightBeC2paManifestStore(absl::string_view payload) const {
  return jumbf::HasDescriptionBoxMatching(payload, kManifestStoreUuid,
                                          kMinimumJumbfDescriptionToggles,
                                          kManifestStoreLabel)
      .value_or(false);
}

}  // namespace credentio
