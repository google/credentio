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

#include "formats/bmff/box_matcher.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "absl/base/nullability.h"
#include "absl/log/die_if_null.h"
#include "absl/strings/string_view.h"
#include "formats/bmff/box_header.h"
#include "formats/bmff/xpath.h"
#include "proto/bmff_based_hash_assertion.pb.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/types.h"

namespace credentio {
namespace {

class ReaderPositionRestorer {
 public:
  explicit ReaderPositionRestorer(riegeli::Reader& reader)
      : reader_(reader), saved_pos_(reader.pos()) {}
  ReaderPositionRestorer(const ReaderPositionRestorer&) = delete;
  ReaderPositionRestorer& operator=(const ReaderPositionRestorer&) = delete;
  ~ReaderPositionRestorer() { reader_.Seek(saved_pos_); }

 private:
  riegeli::Reader& reader_;
  riegeli::Position saved_pos_;
};

bool MatchesViaRandomAccessSeek(riegeli::Reader& input, uint64_t target_offset,
                                absl::string_view expected) {
  if (!input.SupportsRandomAccess()) {
    return false;
  }
  ReaderPositionRestorer restore_pos(input);
  if (!input.Seek(target_offset) || input.pos() != target_offset) {
    return false;
  }
  absl::string_view remaining = expected;
  while (!remaining.empty()) {
    const size_t chunk_len = std::min<size_t>(
        remaining.size(), BMFFBoxMatcher::kMaxPullLookaheadBytes);
    if (!input.Pull(chunk_len)) {
      return false;
    }
    if (absl::string_view(input.cursor(), chunk_len) !=
        remaining.substr(0, chunk_len)) {
      return false;
    }
    input.move_cursor(chunk_len);
    remaining.remove_prefix(chunk_len);
  }
  return true;
}

uint32_t NetworkUInt24(std::string value) {
  uint32_t result = 0;
  for (int i = 0; i < 3; ++i) {
    uint8_t byte = (i < value.size()) ? static_cast<uint8_t>(value[i]) : 0;
    result = (result << 8) | byte;
  }
  return result;
}

bool MatchLength(const BmffRange& bmff_range, const BmffBoxHeader& header) {
  if (!bmff_range.has_length()) {
    return true;
  }
  return header.box_size == bmff_range.length();
}

bool MatchVersion(const BmffRange& bmff_range, const BmffBoxHeader& header) {
  if (!bmff_range.has_version()) {
    return true;
  }
  return header.version == bmff_range.version();
}

bool MatchFlags(const BmffRange& bmff_range, const BmffBoxHeader& header) {
  if (!bmff_range.has_flags()) {
    return true;
  }
  if (!header.IsFullBox()) {
    return false;
  }
  if (!bmff_range.has_exact() || bmff_range.exact()) {
    return header.flags == bmff_range.flags();
  }
  auto desired_flags = NetworkUInt24(std::string(bmff_range.flags()));
  auto box_flags = NetworkUInt24(header.flags);
  return (desired_flags & box_flags) == desired_flags;
}

}  // namespace

BMFFBoxMatcher::BMFFBoxMatcher(BmffRange bmff_range,
                               riegeli::Reader* absl_nonnull input)
    : bmff_range_(std::move(bmff_range)),
      sorted_data_(bmff_range_.data().begin(), bmff_range_.data().end()),
      input_(*ABSL_DIE_IF_NULL(input)) {
  std::stable_sort(sorted_data_.begin(), sorted_data_.end(),
                   [](const BmffData& a, const BmffData& b) {
                     return a.offset() < b.offset();
                   });
}

bool BMFFBoxMatcher::MatchesHeader(const BmffBoxHeader& header) const {
  if (!(XPathMatcher(bmff_range_.xpath()).Matches(header.xpath)) ||
      !MatchLength(bmff_range_, header) || !MatchVersion(bmff_range_, header) ||
      !MatchFlags(bmff_range_, header)) {
    return false;
  }
  for (const auto& data : sorted_data_) {
    if (data.offset() < 0) {
      return false;
    }
    const uint64_t match_start = static_cast<uint64_t>(data.offset());
    const uint64_t match_len = data.value().size();
    if (match_start > header.box_size ||
        match_len > header.box_size - match_start) {
      return false;
    }
    if (header.start > std::numeric_limits<uint64_t>::max() - match_start) {
      return false;
    }
  }
  return true;
}

bool BMFFBoxMatcher::Matches(BmffBoxHeader header) const {
  if (!MatchesHeader(header)) {
    return false;
  }
  for (const auto& data : sorted_data_) {
    const uint64_t match_start = static_cast<uint64_t>(data.offset());
    const uint64_t match_len = data.value().size();
    const uint64_t target_offset = header.start + match_start;
    if (input_.pos() <= target_offset) {
      const uint64_t rel_offset = target_offset - input_.pos();
      if (rel_offset <= kMaxPullLookaheadBytes &&
          match_len <= kMaxPullLookaheadBytes - rel_offset) {
        if (!input_.Pull(rel_offset + match_len)) {
          return false;
        }
        if (absl::string_view(input_.cursor() + rel_offset, match_len) !=
            data.value()) {
          return false;
        }
        continue;
      }
    }
    if (!MatchesViaRandomAccessSeek(input_, target_offset, data.value())) {
      return false;
    }
  }
  return true;
}

std::vector<BMFFBoxMatcher::Range> BMFFBoxMatcher::MatchedRanges(
    BmffBoxHeader header) const {
  std::vector<Range> ranges;
  if (bmff_range_.subsets_size() == 0) {
    ranges.push_back({.offset = header.start,
                      .length = static_cast<int64_t>(header.box_size)});
    return ranges;
  }
  for (const auto& subset : bmff_range_.subsets()) {
    int64_t offset = header.start + subset.offset();
    int64_t end = header.start + subset.offset() + subset.length();
    if (offset > end) {
      // Invalid subset.
      continue;
    }
    if (subset.length() == 0 || end > header.start + header.box_size) {
      end = header.start + header.box_size;
    }
    ranges.push_back(
        {.offset = header.start + subset.offset(), .length = end - offset});
  }
  return ranges;
}
}  // namespace credentio
