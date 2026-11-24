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

#include "testing/test_readers.h"

#include <string>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/string_view.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

namespace credentio {
namespace {

using ::absl_testing::StatusIs;
using ::testing::HasSubstr;

TEST(StreamingFragmentedReaderTest, ReadsDataFragmented) {
  StreamingFragmentedReader reader("hello world", 2);
  EXPECT_FALSE(reader.SupportsRandomAccess());
  EXPECT_FALSE(reader.SupportsRewind());
  EXPECT_FALSE(reader.SupportsSize());

  std::string dest;
  dest.resize(11);
  EXPECT_TRUE(reader.Read(11, dest.data()));
  EXPECT_EQ(dest, "hello world");
}

TEST(StreamingFragmentedReaderTest, SeekPastEndFails) {
  StreamingFragmentedReader reader("hello world", 2);
  EXPECT_FALSE(reader.Seek(100));
  EXPECT_THAT(reader.status(),
              StatusIs(absl::StatusCode::kUnimplemented,
                       HasSubstr("Seek disabled on streaming reader")));
}

TEST(FailingReaderTest, DefaultFailsWithInternalError) {
  FailingReader reader;
  EXPECT_FALSE(reader.Pull(1));
  EXPECT_THAT(reader.status(), StatusIs(absl::StatusCode::kInternal,
                                        HasSubstr("Simulated I/O failure")));
}

TEST(FailingReaderTest, CustomStatusPropagates) {
  FailingReader reader(absl::DataLossError("Corrupt stream"));
  EXPECT_FALSE(reader.Pull(1));
  EXPECT_THAT(reader.status(), StatusIs(absl::StatusCode::kDataLoss,
                                        HasSubstr("Corrupt stream")));
}

}  // namespace
}  // namespace credentio
