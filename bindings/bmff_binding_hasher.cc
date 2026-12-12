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

#include <algorithm>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "bindings/binding_hasher.h"
#include "bindings/input_hasher.h"
#include "formats/bmff/box_header.h"
#include "formats/bmff/box_matcher.h"
#include "formats/bmff/constants.h"
#include "proto/bmff_based_hash_assertion.pb.h"
#include "riegeli/bytes/reader.h"
#include "utils/byte_writers.h"

namespace credentio {

namespace {

std::string Uint64ToBytes(uint64_t value) {
  std::vector<uint8_t> bytes;
  bytes.reserve(sizeof(uint64_t));
  WriteUint64NetworkOrder(value, &bytes);
  return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

absl::Status HashRange(riegeli::Reader& input, uint64_t range_end,
                       uint64_t& stream_pos,
                       std::deque<BMFFBoxMatcher::Range>& pending_exclusions,
                       InputHasher& hasher) {
  while (stream_pos < range_end) {
    if (pending_exclusions.empty() ||
        pending_exclusions.front().offset >= range_end) {
      ABSL_RETURN_IF_ERROR(
          hasher.Update(input, stream_pos, range_end - stream_pos));
      stream_pos = range_end;
      break;
    }
    auto& excl = pending_exclusions.front();
    const uint64_t excl_end = excl.offset + static_cast<uint64_t>(excl.length);
    if (excl.offset > stream_pos) {
      const uint64_t include_end = std::min(excl.offset, range_end);
      ABSL_RETURN_IF_ERROR(
          hasher.Update(input, stream_pos, include_end - stream_pos));
      stream_pos = include_end;
    }
    const uint64_t skip_to = std::min(excl_end, range_end);
    if (!input.Seek(skip_to) || input.pos() != skip_to) {
      return input.StatusOrAnnotate(absl::DataLossError("truncated BMFF box"));
    }
    stream_pos = skip_to;
    if (excl_end <= range_end) {
      pending_exclusions.pop_front();
    } else {
      excl.length = static_cast<int64_t>(excl_end - range_end);
      excl.offset = range_end;
    }
  }
  return absl::OkStatus();
}

}  // namespace

std::optional<std::string> BmffBindingHasher::Digest(
    riegeli::Reader& input) const {
  std::vector<BMFFBoxMatcher> matchers;
  matchers.reserve(assertion_.exclusions_size());
  for (const auto& bmff_range : assertion_.exclusions()) {
    matchers.emplace_back(bmff_range, &input);
  }

  std::unique_ptr<InputHasher> hasher;
  auto ensure_hasher = [&]() -> bool {
    if (hasher != nullptr) {
      return true;
    }
    auto hasher_or = InputHasher::Create(assertion_.alg());
    if (!hasher_or.ok()) {
      tracker_.RecordAlgorithmUnsupported();
      return false;
    }
    hasher = *std::move(hasher_or);
    return true;
  };
  std::deque<BMFFBoxMatcher::Range> pending_exclusions;
  uint64_t stream_pos = input.pos();
  uint64_t last_exclusion_end = stream_pos;
  bool recorded_tracker_error = false;

  absl::Status iterator_status = IterateOverBmffBoxes(
      input,
      [&](const BmffBoxHeader& box) -> absl::StatusOr<bool> {
        if (!ensure_hasher() || hasher == nullptr) {
          recorded_tracker_error = true;
          return false;
        }

        std::vector<BMFFBoxMatcher::Range> exclusions;
        bool is_entire_box_excluded = false;
        for (const auto& matcher : matchers) {
          if (matcher.Matches(box)) {
            exclusions = matcher.MatchedRanges(box);
            is_entire_box_excluded = matcher.IsMatchingEntireBox();
            break;
          }
        }

        const uint64_t box_end = box.start + box.box_size;
        for (const auto& excl : exclusions) {
          if (excl.length <= 0 || excl.offset < box.start ||
              excl.offset >= box_end ||
              static_cast<uint64_t>(excl.length) > box_end - excl.offset ||
              excl.offset < last_exclusion_end) {
            tracker_.RecordMalformed();
            recorded_tracker_error = true;
            return false;
          }
          last_exclusion_end = excl.offset + static_cast<uint64_t>(excl.length);
          pending_exclusions.push_back(excl);
        }

        if (!is_entire_box_excluded && box.IsRootBox()) {
          hasher->Update(Uint64ToBytes(box.start));
        }

        const uint64_t header_end =
            box.start + box.header_size + box.version_and_flags_size;
        const uint64_t target_end =
            (!is_entire_box_excluded && box.IsContainerBox() &&
             (box_end - header_end >= kBmffMinSizeofBoxHeader))
                ? header_end
                : box_end;
        ABSL_RETURN_IF_ERROR(HashRange(input, target_end, stream_pos,
                                       pending_exclusions, *hasher));
        return true;
      },
      [&](const BmffBoxHeader& box) -> absl::Status {
        return HashRange(input, box.start + box.box_size, stream_pos,
                         pending_exclusions, *hasher);
      });

  if (recorded_tracker_error) {
    return std::nullopt;
  }
  if (!iterator_status.ok()) {
    tracker_.RecordGeneralError(iterator_status);
    return std::nullopt;
  }
  if (!ensure_hasher() || hasher == nullptr) {
    return std::nullopt;
  }
  return hasher->Digest();
}

}  // namespace credentio
