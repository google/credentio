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

#ifndef THIRD_PARTY_CREDENTIO_FORMATS_BMFF_BOX_MATCHER_H_
#define THIRD_PARTY_CREDENTIO_FORMATS_BMFF_BOX_MATCHER_H_

#include <cstdint>
#include <vector>

#include "absl/base/attributes.h"
#include "absl/base/nullability.h"
#include "absl/types/span.h"
#include "formats/bmff/box_header.h"
#include "proto/bmff_based_hash_assertion.pb.h"
#include "riegeli/bytes/reader.h"

namespace credentio {

// A matcher to match BMFF boxes against an exclusion in the
// BmffBasedHashAssertion.
class BMFFBoxMatcher {
 public:
  // Maximum lookahead distance (in bytes) from `input_.pos()` that `Matches()`
  // will buffer via `riegeli::Reader::Pull()` without advancing the stream.
  static constexpr uint64_t kMaxPullLookaheadBytes = 4096;

  struct Range {
    uint64_t offset;  // The offset within the file.
    int64_t length;

    bool operator==(const Range& other) const = default;
  };
  BMFFBoxMatcher(BmffRange bmff_range, riegeli::Reader* absl_nonnull input);
  // Returns true if `header` matches the box header criteria (`xpath`,
  // `length`, `version`, `flags`) and all `data` entries fit within
  // `header.box_size`.
  bool MatchesHeader(const BmffBoxHeader& header) const;
  // Returns true if the given Box matches the exclusion BmffRange in a
  // BmffBasedHashAssertion.
  bool Matches(BmffBoxHeader header) const;
  // Returns the unfiltered `BmffData` entries sorted by non-decreasing
  // `offset`. Entries may have negative `offset()` values, which
  // `MatchesHeader()` rejects. The returned span and any views into its
  // elements (such as `entry.value()`) remain valid only while this matcher is
  // alive.
  absl::Span<const BmffData> data() const ABSL_ATTRIBUTE_LIFETIME_BOUND {
    return sorted_data_;
  }
  // Returns a list of data ranges that should be excluded in the hash, which is
  // empty if the box does not match the BmffRange. The caller is responsible
  // for checking any out order or any overlap of the returned ranges.
  // NOTE: callers must check `Matches` first.
  std::vector<Range> MatchedRanges(BmffBoxHeader header) const;
  // Returns true if this is for matching the entirety of the box, rather than
  // some subsets of the box.
  bool IsMatchingEntireBox() const { return bmff_range_.subsets_size() == 0; }

 private:
  BmffRange bmff_range_;
  std::vector<BmffData> sorted_data_;
  riegeli::Reader& input_;
};
}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_FORMATS_BMFF_BOX_MATCHER_H_
