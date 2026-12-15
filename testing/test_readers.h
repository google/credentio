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

#ifndef THIRD_PARTY_CREDENTIO_TESTING_TEST_READERS_H_
#define THIRD_PARTY_CREDENTIO_TESTING_TEST_READERS_H_

#include <algorithm>
#include <cstddef>
#include <utility>

#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "riegeli/base/chain.h"
#include "riegeli/bytes/chain_reader.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/types.h"

namespace credentio {

// Forward-only reader backed by fragmented Chain blocks that disables
// random access, rewind, and size queries to exercise `Pull` coalescing.
class StreamingFragmentedReader : public riegeli::ChainReader<riegeli::Chain> {
 public:
  explicit StreamingFragmentedReader(absl::string_view data,
                                     size_t block_size = 2)
      : riegeli::ChainReader<riegeli::Chain>(
            MakeFragmentedChain(data, block_size)) {}

  bool SupportsRandomAccess() override { return false; }
  bool SupportsRewind() override { return false; }
  bool SupportsSize() override { return false; }

 protected:
  bool SeekBehindScratch(riegeli::Position new_pos) override {
    return Fail(absl::UnimplementedError("Seek disabled on streaming reader"));
  }
  bool SeekSlow(riegeli::Position new_pos) override {
    return Fail(absl::UnimplementedError("Seek disabled on streaming reader"));
  }

 private:
  static riegeli::Chain MakeFragmentedChain(absl::string_view data,
                                            size_t block_size) {
    ABSL_CHECK_GT(block_size, 0);
    riegeli::Chain chain;
    for (size_t i = 0; i < data.size(); i += block_size) {
      const size_t len = std::min<size_t>(block_size, data.size() - i);
      riegeli::Chain block(data.substr(i, len));
      chain.Append(std::move(block),
                   riegeli::Chain::Options().set_min_block_size(1));
    }
    return chain;
  }
};

// A reader that fails with an error status upon pulling bytes.
class FailingReader : public riegeli::Reader {
 public:
  FailingReader()
      : error_status_(absl::InternalError("Simulated I/O failure")) {}
  explicit FailingReader(absl::Status status)
      : error_status_(std::move(status)) {
    ABSL_CHECK(!error_status_.ok());
  }

 protected:
  bool PullSlow(size_t min_length, size_t recommended_length) override {
    return Fail(error_status_);
  }

 private:
  absl::Status error_status_;
};

}  // namespace credentio

namespace credentio_testing {
using ::credentio::FailingReader;
using ::credentio::StreamingFragmentedReader;
}  // namespace credentio_testing

#endif  // THIRD_PARTY_CREDENTIO_TESTING_TEST_READERS_H_
