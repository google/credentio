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

#include "utils/byte_instruction.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "async/async_context.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "riegeli/base/types.h"
#include "riegeli/bytes/copy_all.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/string_reader.h"
#include "riegeli/bytes/string_writer.h"
#include "tracing/labels.h"
#include "tracing/scoped_span.h"
#include "tracing/test_tracing.h"
#include "tracing/tracer_factory.h"

namespace credentio {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::testing::HasSubstr;
using ::testing::Optional;
using ::testing::VariantWith;

struct SuccessfulApplicationTestCase {
  std::string name;
  std::string input;
  std::vector<ByteInstruction> instructions;
  std::string expected;
};

using SuccessfulApplicationTest =
    testing::TestWithParam<SuccessfulApplicationTestCase>;

INSTANTIATE_TEST_SUITE_P(
    ParameterizedTests, SuccessfulApplicationTest,
    testing::ValuesIn<SuccessfulApplicationTestCase>({
        {
            .name = "NoInstructions",
            .input = "hello world",
            .instructions = {},
            .expected = "hello world",
        },
        {
            .name = "EmptyInsert",
            .input = "",
            .instructions = {
                {.operation = ByteInstruction::Operation::kInsert,
                 .offset = 0,
                 .bytes = "foo"},
            },
            .expected = "foo",
        },
        {
            .name = "EmptyReplace",
            .input = "",
            .instructions = {
                {.operation = ByteInstruction::Operation::kReplace,
                 .offset = 0,
                 .bytes = "foo"},
            },
            .expected = "foo",
        },
        {
            .name = "EmptyInstruction",
            .input = "bar",
            .instructions = {
                {.operation = ByteInstruction::Operation::kInsert,
                 .offset = 0,
                 .bytes = ""},
            },
            .expected = "bar",
        },
        {
            .name = "InsertAtStart",
            .input = "bar",
            .instructions = {
                {.operation = ByteInstruction::Operation::kInsert,
                 .offset = 0,
                 .bytes = "foo"},
            },
            .expected = "foobar",
        },
        {
            .name = "InsertAtEnd",
            .input = "bar",
            .instructions = {
                {.operation = ByteInstruction::Operation::kInsert,
                 .offset = 3,
                 .bytes = "foo"},
            },
            .expected = "barfoo",
        },
        {
            .name = "ReplaceAtStart",
            .input = "bar",
            .instructions = {
                {.operation = ByteInstruction::Operation::kReplace,
                 .offset = 0,
                 .bytes = "foo"},
            },
            .expected = "foo",
        },
        {
            .name = "ReplaceAtEnd",
            .input = "bar",
            .instructions = {
                {.operation = ByteInstruction::Operation::kReplace,
                 .offset = 3,
                 .bytes = "foo"},
            },
            .expected = "barfoo",
        },
        {
            .name = "InsertAtMiddle",
            .input = "bar",
            .instructions = {
                {.operation = ByteInstruction::Operation::kInsert,
                 .offset = 1,
                 .bytes = "foo"},
            },
            .expected = "bfooar",
        },
        {
            .name = "ReplaceAtMiddle",
            .input = "bar",
            .instructions = {
                {.operation = ByteInstruction::Operation::kReplace,
                 .offset = 1,
                 .bytes = "foo"},
            },
            .expected = "bfoo",
        },
        {
            .name = "ReplaceInsertReplace",
            .input = "0_________0_________0_________0_________",
            .instructions = {
                {.operation = ByteInstruction::Operation::kReplace,
                 .offset = 10,
                 .bytes = "replace"},
                {.operation = ByteInstruction::Operation::kInsert,
                 .offset = 17,
                 .bytes = "insert"},
                {.operation = ByteInstruction::Operation::kReplace,
                 .offset = 30,
                 .bytes = "second"},
            },
            .expected = "0_________replaceinsert___0_________second____",
        },
        {
            .name = "InsertPastEndOfInput",
            .input = "hello world",
            .instructions = {
                {.operation = ByteInstruction::Operation::kInsert,
                 .offset = 30,
                 .bytes = " goodnight"},
            },
            .expected = "hello world goodnight",
        },
        {
            .name = "ReplacePastEndOfInput",
            .input = "hello world",
            .instructions = {
                {.operation = ByteInstruction::Operation::kReplace,
                 .offset = 30,
                 .bytes = " goodnight"},
            },
            .expected = "hello world goodnight",
        },
        {
            .name = "ReplacePastEndOfInputWithTrailingInstructions",
            .input = "hello world",
            .instructions = {
                {.operation = ByteInstruction::Operation::kReplace,
                 .offset = 6,
                 .bytes = "world goodnight"},
                {.operation = ByteInstruction::Operation::kInsert,
                 .offset = 30,
                 .bytes = " and goodbye"},
            },
            .expected = "hello world goodnight and goodbye",
        },
    }),
    [](const testing::TestParamInfo<SuccessfulApplicationTest::ParamType>&
           info) { return info.param.name; });

TEST_P(SuccessfulApplicationTest, AppliesByteInstructions) {
  riegeli::StringReader<std::string> reader(GetParam().input);
  ABSL_ASSERT_OK(reader.status());
  riegeli::StringWriter<std::string> writer;
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(ApplyByteInstructions(&reader, GetParam().instructions, &writer),
              IsOk());

  ASSERT_TRUE(reader.VerifyEndAndClose());
  ASSERT_TRUE(writer.Close());

  EXPECT_EQ(writer.dest(), GetParam().expected);
}

TEST_P(SuccessfulApplicationTest, AppliesByteInstructionsInPlace) {
  riegeli::StringWriter<std::string> writer(
      GetParam().input, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(ApplyByteInstructions(GetParam().instructions, &writer), IsOk());

  ASSERT_TRUE(writer.Close());

  EXPECT_EQ(writer.dest(), GetParam().expected);
}

TEST_P(SuccessfulApplicationTest, ReadsViaByteInstructionReader) {
  riegeli::StringReader<std::string> source(GetParam().input);
  ABSL_ASSERT_OK(source.status());
  ByteInstructionReader reader(&source, GetParam().instructions);
  ABSL_ASSERT_OK(reader.status());
  EXPECT_EQ(reader.Size(), GetParam().expected.size());

  std::string actual;
  riegeli::StringWriter<> writer(&actual);
  EXPECT_THAT(riegeli::CopyAll(reader, writer), IsOk());
  ASSERT_TRUE(reader.VerifyEndAndClose());
  ASSERT_TRUE(writer.Close());

  EXPECT_EQ(actual, GetParam().expected);
}

TEST_P(SuccessfulApplicationTest, ReadsByteByByteAndSeeksViaReader) {
  riegeli::StringReader<std::string> source(GetParam().input);
  ABSL_ASSERT_OK(source.status());
  ByteInstructionReader reader(&source, GetParam().instructions);
  ABSL_ASSERT_OK(reader.status());

  std::string actual;
  char c;
  while (reader.Read(1, &c)) {
    actual.push_back(c);
  }
  ABSL_ASSERT_OK(reader.status());
  EXPECT_EQ(actual, GetParam().expected);

  if (!GetParam().expected.empty()) {
    const size_t mid = GetParam().expected.size() / 2;
    ASSERT_TRUE(reader.Seek(mid));
    std::string tail;
    ASSERT_TRUE(reader.Read(GetParam().expected.size() - mid, tail));
    EXPECT_EQ(tail, GetParam().expected.substr(mid));
  }
}

TEST_P(SuccessfulApplicationTest, PartialCopiesAfterPullViaReader) {
  riegeli::StringReader<std::string> source(GetParam().input);
  ABSL_ASSERT_OK(source.status());
  ByteInstructionReader reader(&source, GetParam().instructions);
  ABSL_ASSERT_OK(reader.status());

  std::string actual;
  riegeli::StringWriter<> writer(&actual);
  uint64_t remaining = GetParam().expected.size();
  while (remaining > 0) {
    ASSERT_TRUE(reader.Pull(1));
    const uint64_t chunk = std::min<uint64_t>(remaining, 3);
    ASSERT_TRUE(reader.Copy(chunk, writer));
    remaining -= chunk;
  }
  ASSERT_TRUE(reader.VerifyEndAndClose());
  ASSERT_TRUE(writer.Close());
  EXPECT_EQ(actual, GetParam().expected);
}

TEST(SuccessfulApplicationTest, ReaderNotAtStart) {
  riegeli::StringReader<> reader("hello world");
  ABSL_ASSERT_OK(reader.status());
  ASSERT_TRUE(reader.Seek(8));

  riegeli::StringWriter<std::string> writer;
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(
      ApplyByteInstructions(&reader,
                            {{.operation = ByteInstruction::Operation::kReplace,
                              .offset = 6,
                              .bytes = "W"}},
                            &writer),
      IsOk());

  ASSERT_TRUE(reader.VerifyEndAndClose());
  ASSERT_TRUE(writer.Close());

  EXPECT_EQ(writer.dest(), "hello World");
}

TEST(SuccessfulApplicationTest, WriterNotAtStart) {
  riegeli::StringWriter<std::string> writer(
      "hello world", riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(writer.status());
  ASSERT_TRUE(writer.Seek(8));

  EXPECT_THAT(
      ApplyByteInstructions({{.operation = ByteInstruction::Operation::kReplace,
                              .offset = 6,
                              .bytes = "W"}},
                            &writer),
      IsOk());

  ASSERT_TRUE(writer.Close());

  EXPECT_EQ(writer.dest(), "hello World");
}

TEST(FailedApplicationTest, ReaderClosed) {
  riegeli::StringReader<> reader("hello world");
  ABSL_ASSERT_OK(reader.status());
  reader.Close();

  riegeli::StringWriter<std::string> writer;
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(ApplyByteInstructions(&reader, {}, &writer),
              StatusIs(absl::StatusCode::kFailedPrecondition,
                       HasSubstr("Object closed")));
}

TEST(FailedApplicationTest, WriterClosed) {
  riegeli::StringReader<> reader("hello world");
  ABSL_ASSERT_OK(reader.status());

  riegeli::StringWriter<std::string> writer;
  ABSL_ASSERT_OK(writer.status());
  writer.Close();

  EXPECT_THAT(ApplyByteInstructions(&reader, {}, &writer),
              StatusIs(absl::StatusCode::kFailedPrecondition,
                       HasSubstr("Object closed")));
}

TEST(FailedApplicationTest, InstructionOutOfOrder) {
  riegeli::StringReader<> reader("hello world");
  ABSL_ASSERT_OK(reader.status());

  riegeli::StringWriter<std::string> writer;
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(
      ApplyByteInstructions(&reader,
                            {{.operation = ByteInstruction::Operation::kReplace,
                              .offset = 5,
                              .bytes = "da"},
                             {.operation = ByteInstruction::Operation::kReplace,
                              .offset = 2,
                              .bytes = "da"}},
                            &writer),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("must be in ascending order")));
}

TEST(FailedApplicationTest, TrailingInstructionOutOfOrder) {
  riegeli::StringReader<> reader("hello world");
  ABSL_ASSERT_OK(reader.status());

  riegeli::StringWriter<std::string> writer;
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(
      ApplyByteInstructions(&reader,
                            {{.operation = ByteInstruction::Operation::kInsert,
                              .offset = 100,
                              .bytes = "da"},
                             {.operation = ByteInstruction::Operation::kInsert,
                              .offset = 2,
                              .bytes = "da"}},
                            &writer),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("must be in ascending order")));
}

class PrematureEofReader : public riegeli::StringReader<> {
 public:
  PrematureEofReader(absl::string_view data, uint64_t fake_size)
      : riegeli::StringReader<>(data), fake_size_(fake_size) {}

  std::optional<riegeli::Position> SizeImpl() override { return fake_size_; }

 private:
  uint64_t fake_size_;
};

TEST(FailedApplicationTest, UnexpectedEofDuringCopy) {
  PrematureEofReader reader("hello", 100);
  ABSL_ASSERT_OK(reader.status());

  riegeli::StringWriter<std::string> writer;
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(
      ApplyByteInstructions(&reader,
                            {{.operation = ByteInstruction::Operation::kReplace,
                              .offset = 10,
                              .bytes = "x"}},
                            &writer),
      StatusIs(absl::StatusCode::kDataLoss,
               HasSubstr("Unexpected EOF while copying source data")));
}

TEST(FailedApplicationTest, UnexpectedEofDuringSkip) {
  PrematureEofReader reader("hello", 100);
  ABSL_ASSERT_OK(reader.status());

  riegeli::StringWriter<std::string> writer;
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(
      ApplyByteInstructions(&reader,
                            {{.operation = ByteInstruction::Operation::kReplace,
                              .offset = 0,
                              .bytes = "xxxxxxxxxx"}},
                            &writer),
      StatusIs(absl::StatusCode::kDataLoss,
               HasSubstr("Unexpected EOF while skipping source data")));
}

TEST(FailedApplicationInPlaceTest, WriterClosed) {
  riegeli::StringWriter<std::string> writer(
      "hello world", riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(writer.status());
  writer.Close();

  EXPECT_THAT(ApplyByteInstructions({}, &writer),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("failed to seek to start of file")));
}

TEST(FailedApplicationInPlaceTest, WriterClosedAtStart) {
  riegeli::StringWriter<std::string> writer;
  ABSL_ASSERT_OK(writer.status());
  writer.Close();

  EXPECT_THAT(ApplyByteInstructions({}, &writer),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("failed to seek to start of file")));
}

TEST(FailedApplicationInPlaceTest, InstructionOutOfOrder) {
  riegeli::StringWriter<std::string> writer(
      "hello world", riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(
      ApplyByteInstructions({{.operation = ByteInstruction::Operation::kReplace,
                              .offset = 5,
                              .bytes = "da"},
                             {.operation = ByteInstruction::Operation::kReplace,
                              .offset = 2,
                              .bytes = "da"}},
                            &writer),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("must be in ascending order")));
}

TEST(FailedApplicationInPlaceTest, TrailingInstructionOutOfOrder) {
  riegeli::StringWriter<std::string> writer(
      "hello world", riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(
      ApplyByteInstructions({{.operation = ByteInstruction::Operation::kInsert,
                              .offset = 100,
                              .bytes = "da"},
                             {.operation = ByteInstruction::Operation::kInsert,
                              .offset = 2,
                              .bytes = "da"}},
                            &writer),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("must be in ascending order")));
}

TEST(SuccessfulApplicationTest, InPlaceMultiChunkShift) {
  // Exceeds the 1 MiB internal chunk size to exercise multi-chunk Chain copies.
  const std::string original(2 * 1024 * 1024 + 123, 'a');
  riegeli::StringWriter<std::string> writer(
      original, riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(
      ApplyByteInstructions({{.operation = ByteInstruction::Operation::kInsert,
                              .offset = 10,
                              .bytes = "INSERTED_HEADER"}},
                            &writer),
      IsOk());
  ASSERT_TRUE(writer.Close());

  std::string expected = original;
  expected.insert(10, "INSERTED_HEADER");
  EXPECT_EQ(writer.dest(), expected);
}

TEST(CalculateBytesWrittenTest, IsCopyEmptyFile) {
  EXPECT_EQ(CalculateBytesWritten({}, /*file_size=*/0, /*is_copy=*/true), 0);
  EXPECT_EQ(
      CalculateBytesWritten({{.operation = ByteInstruction::Operation::kInsert,
                              .offset = 0,
                              .bytes = "hello"}},
                            /*file_size=*/0, /*is_copy=*/true),
      5);
}

TEST(CalculateBytesWrittenTest, IsCopyNoInstructions) {
  EXPECT_EQ(CalculateBytesWritten({}, /*file_size=*/100, /*is_copy=*/true),
            100);
}

TEST(CalculateBytesWrittenTest, IsCopyOnlyInserts) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 10,
       .bytes = "hello"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 50,
       .bytes = "world!"},
  };
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/true),
      100 + 5 + 6);
}

TEST(CalculateBytesWrittenTest, IsCopyOnlyReplaces) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 10,
       .bytes = "hello"},
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 50,
       .bytes = "world!"},
  };
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/true),
      100);
}

TEST(CalculateBytesWrittenTest, IsCopyMixed) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 10,
       .bytes = "replace"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 40,
       .bytes = "insert_data"},
  };
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/true),
      100 + 11);
}

TEST(CalculateBytesWrittenTest, InPlaceEmptyFile) {
  EXPECT_EQ(CalculateBytesWritten({}, /*file_size=*/0, /*is_copy=*/false), 0);
  EXPECT_EQ(
      CalculateBytesWritten({{.operation = ByteInstruction::Operation::kInsert,
                              .offset = 0,
                              .bytes = "hello"}},
                            /*file_size=*/0, /*is_copy=*/false),
      5);
  EXPECT_EQ(
      CalculateBytesWritten({{.operation = ByteInstruction::Operation::kReplace,
                              .offset = 0,
                              .bytes = "hello"}},
                            /*file_size=*/0, /*is_copy=*/false),
      5);
}

TEST(CalculateBytesWrittenTest, InPlaceNoInstructions) {
  EXPECT_EQ(CalculateBytesWritten({}, /*file_size=*/100, /*is_copy=*/false), 0);
}

TEST(CalculateBytesWrittenTest, InPlaceOnlyReplaces) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 5,
       .bytes = "abc"},
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 50,
       .bytes = "12345"},
  };
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      3 + 5);
}

TEST(CalculateBytesWrittenTest, InPlaceOnlyInsertsSingle) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 40,
       .bytes = "12345"},
  };
  // Shifted bytes: (100 - 40) = 60, inserted bytes: 5 -> total 65
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      65);
}

TEST(CalculateBytesWrittenTest, InPlaceOnlyInsertsMultiple) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 20,
       .bytes = "12345"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 50,
       .bytes = "abc"},
  };
  // First insert offset: 20 -> Shifted bytes: 80, inserts: 5 + 3 = 8 -> total
  // 88
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      88);
}

TEST(CalculateBytesWrittenTest, InPlaceReplaceBeforeInsert) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 5,
       .bytes = "1234567890"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 40,
       .bytes = "abcdefghij"},
  };
  // Replace before insert: 10, first insert offset: 40 -> shifted: 60, insert:
  // 10 -> total 10 + 60 + 10 = 80
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      80);
}

TEST(CalculateBytesWrittenTest, InPlaceReplaceAfterInsert) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 10,
       .bytes = "12345"},
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 50,
       .bytes = "abcdefghij"},
  };
  // First insert offset: 10 -> shifted: 90, insert: 5, replace before insert: 0
  // -> total 95
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      95);
}

TEST(CalculateBytesWrittenTest, InPlaceReplaceBeforeAndAfterInsert) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 2,
       .bytes = "12345678"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 20,
       .bytes = "123456789012345"},
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 60,
       .bytes = "123456789012"},
  };
  // Replace before insert: 8, first insert offset: 20 -> shifted: 80, insert:
  // 15 -> total 8 + 80 + 15 = 103
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      103);
}

TEST(CalculateBytesWrittenTest, InPlaceInsertPastEndOfFile) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 120,
       .bytes = "1234567890"},  // 10 bytes past EOF (file_size = 100)
  };
  // Offset 120 >= 100: no shifted original bytes -> bytes_shifted = 0, insert =
  // 10 -> total 10
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      10);
}

TEST(CalculateBytesWrittenTest, InPlaceInsertPastEndOfFileWithPriorReplace) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 10,
       .bytes = "12345"},  // 5 bytes replaced before insert
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 120,
       .bytes = "1234567890"},  // 10 bytes past EOF
  };
  // Replace before insert = 5, offset 120 >= 100: bytes_shifted = 0, insert =
  // 10 -> total 15
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      15);
}

TEST(CalculateBytesWrittenTest, InPlaceInsertAtEndOfFileBoundary) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 100,
       .bytes = "1234567890"},  // 10 bytes at exact EOF (file_size = 100)
  };
  // Offset 100 >= 100: bytes_shifted = 0, insert = 10 -> total 10
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      10);
}

TEST(CalculateBytesWrittenTest, InPlaceInsertJustBeforeEndOfFile) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 99,
       .bytes = "1234567890"},  // 10 bytes at offset 99 (file_size = 100)
  };
  // Offset 99 < 100: bytes_shifted = 100 - 99 = 1, insert = 10 -> total 11
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      11);
}

TEST(CalculateBytesWrittenTest, IsCopyInsertPastEndOfFile) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 120,
       .bytes = "1234567890"},  // 10 bytes past EOF (file_size = 100)
  };
  // In copy mode, entire original file is written -> bytes_shifted = 100,
  // insert = 10 -> total 110
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/true),
      110);
}

TEST(CalculateBytesWrittenTest, IsCopyEmptyFileWithReplace) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 0,
       .bytes = "12345"},  // Replace 5 bytes on file_size = 0
  };
  // file_size = 0, replace 5 bytes: instruction is written as append -> total 5
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/0, /*is_copy=*/true),
      5);
}

TEST(CalculateBytesWrittenTest, InPlaceReplacePastEndOfFileNoInsert) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 120,
       .bytes = "12345"},  // 5 bytes replace past EOF (file_size = 100)
  };
  // No insert: bytes_shifted = 0, sum_replace_before_insert = 5 -> total 5
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      5);
}

TEST(CalculateBytesWrittenTest, InPlaceMultipleInsertsFirstPastEOF) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 120,
       .bytes = "12345"},  // 5 bytes at offset 120
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 150,
       .bytes = "1234567890"},  // 10 bytes at offset 150
  };
  // First insert offset 120 >= 100: bytes_shifted = 0, sum_insert = 15 -> total
  // 15
  EXPECT_EQ(
      CalculateBytesWritten(instructions, /*file_size=*/100, /*is_copy=*/false),
      15);
}

TEST(ByteInstructionReaderTest, FailsWhenReaderClosed) {
  riegeli::StringReader<> source("hello world");
  source.Close();
  ByteInstructionReader reader(&source, {});
  EXPECT_THAT(reader.status(), StatusIs(absl::StatusCode::kFailedPrecondition,
                                        HasSubstr("Object closed")));
}

TEST(ByteInstructionReaderTest, FailsWhenInstructionOutOfOrder) {
  riegeli::StringReader<> source("hello world");
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 5,
       .bytes = "da"},
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 2,
       .bytes = "da"},
  };
  ByteInstructionReader reader(&source, instructions);
  EXPECT_THAT(reader.status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("must be in ascending order")));
}

TEST(ByteInstructionReaderTest, FailsOnUnexpectedEofDuringCopy) {
  PrematureEofReader source("hello", 100);
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 10,
       .bytes = "x"},
  };
  ByteInstructionReader reader(&source, instructions);
  std::string out;
  riegeli::StringWriter<> writer(&out);
  EXPECT_THAT(riegeli::CopyAll(reader, writer),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("Unexpected EOF while copying source data")));
}

TEST(ByteInstructionReaderTest, FailsOnUnexpectedEofDuringSkip) {
  PrematureEofReader source("hello", 100);
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 0,
       .bytes = "xxxxxxxxxx"},
  };
  ByteInstructionReader reader(&source, instructions);
  std::string out;
  riegeli::StringWriter<> writer(&out);
  EXPECT_THAT(riegeli::CopyAll(reader, writer),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("Unexpected EOF while skipping source data")));
}

TEST(SortByteInstructionsTest, PlacesInsertBeforeReplaceAtSameOffset) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 0,
       .bytes = "REPL"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 0,
       .bytes = "INS_"},
  };
  SortByteInstructions(instructions);
  ASSERT_EQ(instructions.size(), 2);
  EXPECT_EQ(instructions[0].operation, ByteInstruction::Operation::kInsert);
  EXPECT_EQ(instructions[1].operation, ByteInstruction::Operation::kReplace);

  riegeli::StringReader<> source("orig_tail");
  ByteInstructionReader reader(&source, instructions);
  std::string out;
  riegeli::StringWriter<> writer(&out);
  EXPECT_THAT(riegeli::CopyAll(reader, writer), IsOk());
  ASSERT_TRUE(writer.Close());
  EXPECT_EQ(out, "INS_REPL_tail");
}

TEST(SortByteInstructionsTest,
     SortsByAscendingOffsetAndPreservesRelativeOrder) {
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 20,
       .bytes = "tail"},
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 5,
       .bytes = "REPL"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 5,
       .bytes = "first_"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 5,
       .bytes = "second_"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 0,
       .bytes = "head"},
  };
  SortByteInstructions(instructions);

  std::vector<ByteInstruction> expected = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 0,
       .bytes = "head"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 5,
       .bytes = "first_"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 5,
       .bytes = "second_"},
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 5,
       .bytes = "REPL"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 20,
       .bytes = "tail"},
  };
  EXPECT_EQ(instructions, expected);
}

class NonSeekableSizedReader : public riegeli::StringReader<> {
 public:
  using riegeli::StringReader<>::StringReader;

  bool SupportsRandomAccess() override { return false; }
  bool SupportsRewind() override { return false; }
  bool SupportsSize() override { return true; }

 protected:
  std::optional<riegeli::Position> SizeImpl() override { return limit_pos(); }
};

class UnsizableReader : public riegeli::StringReader<> {
 public:
  using riegeli::StringReader<>::StringReader;

  bool SupportsSize() override { return false; }
  std::optional<riegeli::Position> SizeImpl() override { return std::nullopt; }
};

// Supports both newer Riegeli (`HintReadAllImpl()`) and older Riegeli
// (`SetReadAllHintImpl(bool)`) pinned in MODULE.bazel.
template <typename Base,
          bool kHasHintReadAll = requires(Base& r) { r.HintReadAll(); }>
class HintTrackingReaderImpl;

template <typename Base>
class HintTrackingReaderImpl<Base, true> : public Base {
 public:
  using Base::Base;
  bool hinted_read_all() const { return hinted_read_all_; }

 protected:
  void HintReadAllImpl() override {
    hinted_read_all_ = true;
    Base::HintReadAllImpl();
  }

 private:
  bool hinted_read_all_ = false;
};

template <typename Base>
class HintTrackingReaderImpl<Base, false> : public Base {
 public:
  using Base::Base;
  bool hinted_read_all() const { return hinted_read_all_; }

 protected:
  void SetReadAllHintImpl(bool read_all_hint) override {
    hinted_read_all_ = read_all_hint;
    Base::SetReadAllHintImpl(read_all_hint);
  }

 private:
  bool hinted_read_all_ = false;
};

using HintTrackingReader =
    HintTrackingReaderImpl<riegeli::StringReader<std::string>>;

TEST(ByteInstructionReaderTest, HintsReadAllOnSource) {
  HintTrackingReader source("hello world");
  ByteInstructionReader reader(&source, {});
  EXPECT_TRUE(source.hinted_read_all());
}

TEST(ByteInstructionReaderTest, FailsWhenSourceDoesNotSupportSize) {
  UnsizableReader source("hello world");
  ByteInstructionReader reader(&source, {});
  EXPECT_THAT(reader.status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("Source does not have a size")));
}

TEST(ByteInstructionReaderTest, FailsWhenPastEofInstructionOutOfOrder) {
  riegeli::StringReader<> source("hello");
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 15,
       .bytes = "b"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 10,
       .bytes = "a"},
  };
  ByteInstructionReader reader(&source, instructions);
  EXPECT_THAT(reader.status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("must be in ascending order")));
}

TEST(ByteInstructionReaderTest, SeeksToEndAndBeyond) {
  riegeli::StringReader<> source("hello");
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 5,
       .bytes = " world"},
  };
  ByteInstructionReader reader(&source, instructions);
  ABSL_ASSERT_OK(reader.status());
  EXPECT_EQ(reader.Size(), 11);

  EXPECT_TRUE(reader.Seek(11));
  EXPECT_EQ(reader.pos(), 11);

  EXPECT_FALSE(reader.Seek(12));
  EXPECT_EQ(reader.pos(), 11);
}

TEST(ByteInstructionReaderTest, CopyDoesNotSeekSourceDuringPastEofInsertion) {
  riegeli::StringReader<std::string> source("hello");
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 10,
       .bytes = "world"},
  };
  ByteInstructionReader reader(&source, instructions);
  std::string actual;
  riegeli::StringWriter<> writer(&actual);
  ASSERT_THAT(riegeli::CopyAll(reader, writer), IsOk());
  ASSERT_TRUE(writer.Close());
  EXPECT_EQ(actual, "helloworld");
  EXPECT_EQ(source.pos(), 5);
}

TEST(ByteInstructionReaderTest, ReadDoesNotSeekSourceDuringPastEofInsertion) {
  riegeli::StringReader<std::string> source("hello");
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 10,
       .bytes = "world"},
  };
  ByteInstructionReader reader(&source, instructions);
  std::string actual;
  char c;
  while (reader.Read(1, &c)) {
    actual.push_back(c);
  }
  EXPECT_EQ(actual, "helloworld");
  EXPECT_EQ(source.pos(), 5);
}

TEST(ByteInstructionReaderTest, ForwardsSourceRandomAccessAndRewindSupport) {
  riegeli::StringReader<> seekable_source("hello");
  ByteInstructionReader seekable_reader(&seekable_source, {});
  ABSL_ASSERT_OK(seekable_reader.status());
  EXPECT_TRUE(seekable_reader.SupportsRandomAccess());
  EXPECT_TRUE(seekable_reader.SupportsRewind());
  EXPECT_TRUE(seekable_reader.SupportsSize());

  NonSeekableSizedReader non_seekable_source("hello");
  ByteInstructionReader non_seekable_reader(&non_seekable_source, {});
  ABSL_ASSERT_OK(non_seekable_reader.status());
  EXPECT_FALSE(non_seekable_reader.SupportsRandomAccess());
  EXPECT_FALSE(non_seekable_reader.SupportsRewind());
  EXPECT_TRUE(non_seekable_reader.SupportsSize());
}

TEST(ByteInstructionReaderTest, FailsWhenSourceCannotSeekToStart) {
  class UnbufferedNonRewindableReader : public riegeli::Reader {
   public:
    UnbufferedNonRewindableReader() { move_limit_pos(2); }
    bool SupportsSize() override { return true; }

   protected:
    bool PullSlow(size_t, size_t) override { return false; }
    bool SeekSlow(riegeli::Position) override { return false; }
    std::optional<riegeli::Position> SizeImpl() override { return 5; }
  };
  UnbufferedNonRewindableReader source;
  ByteInstructionReader reader(&source, {});
  EXPECT_THAT(reader.status(),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("failed to seek to start of file")));
}

TEST(ByteInstructionReaderTest, ReadFailsOnUnexpectedEofDuringSourcePull) {
  PrematureEofReader source("hello", 100);
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 10,
       .bytes = "x"},
  };
  ByteInstructionReader reader(&source, instructions);
  std::string out;
  EXPECT_FALSE(reader.Read(20, out));
  EXPECT_THAT(reader.status(),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("Unexpected EOF while copying source data")));
}

TEST(ByteInstructionReaderTest, ReadFailsOnUnexpectedEofDuringSourceSeek) {
  PrematureEofReader source("hello", 100);
  ByteInstructionReader reader(&source, {});
  ASSERT_TRUE(reader.Seek(20));
  EXPECT_FALSE(reader.Pull());
  EXPECT_THAT(reader.status(),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("Unexpected EOF while copying source data")));
}

TEST(ByteInstructionReaderTest, ReadFailsOnUnexpectedEofDuringReplaceSkip) {
  PrematureEofReader source("hello", 100);
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 0,
       .bytes = "xxxxxxxxxx"},
  };
  ByteInstructionReader reader(&source, instructions);
  EXPECT_FALSE(reader.Pull());
  EXPECT_THAT(reader.status(),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("Unexpected EOF while skipping source data")));
}

TEST(ByteInstructionReaderTest,
     ReadFailsOnUnexpectedEofSeekingToReplaceOffset) {
  PrematureEofReader source("hello", 100);
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 10,
       .bytes = "xx"},
  };
  ByteInstructionReader reader(&source, instructions);
  ASSERT_TRUE(reader.Seek(10));
  EXPECT_FALSE(reader.Pull());
  EXPECT_THAT(reader.status(),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("Unexpected EOF while copying source data")));
}

TEST(ByteInstructionReaderTest,
     CopyFailsOnUnexpectedEofSeekingToReplaceOffset) {
  PrematureEofReader source("hello", 100);
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 10,
       .bytes = "xx"},
  };
  ByteInstructionReader reader(&source, instructions);
  ASSERT_TRUE(reader.Seek(10));
  std::string out;
  riegeli::StringWriter<> writer(&out);
  EXPECT_FALSE(reader.Copy(2, writer));
  EXPECT_THAT(reader.status(),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("Unexpected EOF while copying source data")));
}

TEST(ByteInstructionReaderTest, CopyFailsOnUnexpectedEofDuringSourceSeek) {
  PrematureEofReader source("hello", 100);
  ByteInstructionReader reader(&source, {});
  ASSERT_TRUE(reader.Seek(20));
  std::string out;
  riegeli::StringWriter<> writer(&out);
  EXPECT_FALSE(reader.Copy(5, writer));
  EXPECT_THAT(reader.status(),
              StatusIs(absl::StatusCode::kDataLoss,
                       HasSubstr("Unexpected EOF while copying source data")));
}

TEST(ByteInstructionReaderTest, CopyPastEndCopiesAvailableAndStaysOk) {
  riegeli::StringReader<> source("hello");
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 5,
       .bytes = " world"},
  };
  ByteInstructionReader reader(&source, instructions);
  std::string out;
  riegeli::StringWriter<> writer(&out);
  EXPECT_FALSE(reader.Copy(20, writer));
  EXPECT_THAT(reader.status(), IsOk());
  ASSERT_TRUE(writer.Close());
  EXPECT_EQ(out, "hello world");
}

TEST(ByteInstructionReaderTest, CopyInstructionSegmentToClosedWriterFails) {
  riegeli::StringReader<> source("world");
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 0,
       .bytes = "hello "},
  };
  ByteInstructionReader reader(&source, instructions);
  std::string out;
  riegeli::StringWriter<> writer(&out);
  writer.Close();
  EXPECT_FALSE(reader.Copy(6, writer));
  EXPECT_THAT(reader.status(), IsOk());
}

TEST(ByteInstructionReaderTest,
     IncrementalCopyAcrossReplaceSegmentOnNonRewindableSource) {
  class NonRewindableSizedReader : public riegeli::Reader {
   public:
    explicit NonRewindableSizedReader(absl::string_view data) : data_(data) {}

    bool SupportsSize() override { return true; }

   protected:
    bool PullSlow(size_t /*min_length*/,
                  size_t /*recommended_length*/) override {
      if (limit_pos() >= data_.size()) {
        set_buffer();
        return false;
      }
      const size_t pos = static_cast<size_t>(limit_pos());
      set_buffer(data_.data() + pos, data_.size() - pos);
      move_limit_pos(data_.size() - pos);
      return true;
    }

    bool SeekSlow(riegeli::Position new_pos) override {
      if (new_pos < pos()) return false;
      const riegeli::Position clamped =
          std::min<riegeli::Position>(new_pos, data_.size());
      set_buffer();
      set_limit_pos(clamped);
      return new_pos <= data_.size();
    }

    std::optional<riegeli::Position> SizeImpl() override {
      return data_.size();
    }

   private:
    absl::string_view data_;
  };

  NonRewindableSizedReader source("hello world");
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = 0,
       .bytes = "HELLO"},
  };
  ByteInstructionReader reader(&source, instructions);
  ABSL_ASSERT_OK(reader.status());

  std::string out;
  riegeli::StringWriter<> writer(&out);
  ASSERT_TRUE(reader.Copy(2, writer));
  ASSERT_TRUE(reader.Copy(3, writer));
  ASSERT_TRUE(reader.Copy(6, writer));
  ASSERT_TRUE(writer.Close());
  EXPECT_THAT(reader.status(), IsOk());
  EXPECT_EQ(out, "HELLO world");
}

TEST(ByteInstructionReaderTest,
     FailsOnVirtualPositionOverflowDuringRemainingSource) {
  PrematureEofReader source("", std::numeric_limits<uint64_t>::max());
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 0,
       .bytes = "a"},
  };
  ByteInstructionReader reader(&source, instructions);
  EXPECT_THAT(reader.status(), StatusIs(absl::StatusCode::kResourceExhausted,
                                        HasSubstr("Reader position overflow")));
}

TEST(ByteInstructionReaderTest,
     FailsOnVirtualPositionOverflowDuringSourceCopy) {
  PrematureEofReader source("", std::numeric_limits<uint64_t>::max());
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 0,
       .bytes = "ab"},
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = std::numeric_limits<uint64_t>::max() - 1,
       .bytes = "c"},
  };
  ByteInstructionReader reader(&source, instructions);
  EXPECT_THAT(reader.status(), StatusIs(absl::StatusCode::kResourceExhausted,
                                        HasSubstr("Reader position overflow")));
}

TEST(ByteInstructionReaderTest,
     FailsOnVirtualPositionOverflowDuringInstructionSegment) {
  PrematureEofReader source("", std::numeric_limits<uint64_t>::max());
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 0,
       .bytes = "ab"},
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = std::numeric_limits<uint64_t>::max() - 2,
       .bytes = "cde"},
  };
  ByteInstructionReader reader(&source, instructions);
  EXPECT_THAT(reader.status(), StatusIs(absl::StatusCode::kResourceExhausted,
                                        HasSubstr("Reader position overflow")));
}

TEST(ByteInstructionReaderTest,
     FailsOnVirtualPositionOverflowDuringPastEofAppend) {
  PrematureEofReader source("", std::numeric_limits<uint64_t>::max());
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = std::numeric_limits<uint64_t>::max(),
       .bytes = "a"},
  };
  ByteInstructionReader reader(&source, instructions);
  EXPECT_THAT(reader.status(), StatusIs(absl::StatusCode::kResourceExhausted,
                                        HasSubstr("Reader position overflow")));
}

TEST(ByteInstructionReaderTest, AllowsExactMaxVirtualPosition) {
  PrematureEofReader source("", std::numeric_limits<uint64_t>::max() - 3);
  std::vector<ByteInstruction> instructions = {
      {.operation = ByteInstruction::Operation::kInsert,
       .offset = 0,
       .bytes = "abc"},
  };
  ByteInstructionReader reader(&source, instructions);
  ABSL_ASSERT_OK(reader.status());
  EXPECT_EQ(reader.Size(), std::numeric_limits<uint64_t>::max());
}

TEST(ApplyByteInstructionsTracingTest, CopyRecordsSpanAndAttributes) {
  credentio_tracing::TestTracerFactory tracer_factory;
  AsyncContext context;
  context.SetExtension<credentio_tracing::TracerFactory>(
      std::shared_ptr<credentio_tracing::TracerFactory>(&tracer_factory,
                                                        [](void*) {}));

  auto parent_tracer = tracer_factory.GetTracer("ParentTracer");
  credentio_tracing::ScopedSpan parent_span(
      parent_tracer->StartSpan("ParentOperation", {}));

  riegeli::StringReader<std::string> reader("hello world");
  ABSL_ASSERT_OK(reader.status());
  riegeli::StringWriter<std::string> writer;
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(
      ApplyByteInstructions(&reader,
                            {{.operation = ByteInstruction::Operation::kInsert,
                              .offset = 5,
                              .bytes = " there"}},
                            &writer, context),
      IsOk());

  auto tracer =
      tracer_factory.GetTestTracer(credentio_tracing::kTracerByteInstruction);
  ASSERT_NE(tracer, nullptr);
  auto span = tracer->GetSpan(credentio_tracing::kSpanApplyByteInstructions);
  ASSERT_NE(span, nullptr);
  EXPECT_TRUE(span->ended());
  EXPECT_THAT(span->status(), IsOk());
  auto recorded_parent =
      tracer_factory.GetTestTracer("ParentTracer")->GetSpan("ParentOperation");
  ASSERT_NE(recorded_parent, nullptr);
  EXPECT_TRUE(span->IsChildOf(*recorded_parent));
  EXPECT_THAT(span->GetAttribute(credentio_tracing::kAttrInputAssetSize),
              Optional(VariantWith<uint64_t>(11)));
  EXPECT_THAT(span->GetAttribute(credentio_tracing::kAttrBytesWritten),
              Optional(VariantWith<uint64_t>(17)));
  EXPECT_THAT(span->GetAttribute(credentio_tracing::kAttrOutputAssetSize),
              Optional(VariantWith<uint64_t>(17)));
}

TEST(ApplyByteInstructionsTracingTest, InPlaceRecordsSpanAndAttributes) {
  credentio_tracing::TestTracerFactory tracer_factory;
  AsyncContext context;
  context.SetExtension<credentio_tracing::TracerFactory>(
      std::shared_ptr<credentio_tracing::TracerFactory>(&tracer_factory,
                                                        [](void*) {}));

  riegeli::StringWriter<std::string> writer(
      "hello world", riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(writer.status());

  EXPECT_THAT(
      ApplyByteInstructions({{.operation = ByteInstruction::Operation::kInsert,
                              .offset = 5,
                              .bytes = " there"}},
                            &writer, context),
      IsOk());

  auto tracer =
      tracer_factory.GetTestTracer(credentio_tracing::kTracerByteInstruction);
  ASSERT_NE(tracer, nullptr);
  auto span = tracer->GetSpan(credentio_tracing::kSpanApplyByteInstructions);
  ASSERT_NE(span, nullptr);
  EXPECT_TRUE(span->ended());
  EXPECT_THAT(span->status(), IsOk());
  EXPECT_THAT(span->GetAttribute(credentio_tracing::kAttrInputAssetSize),
              Optional(VariantWith<uint64_t>(11)));
  // In-place insert at offset 5 shifts 6 bytes (" world") and inserts 6 bytes
  // (" there") = 12 bytes written.
  EXPECT_THAT(span->GetAttribute(credentio_tracing::kAttrBytesWritten),
              Optional(VariantWith<uint64_t>(12)));
  EXPECT_THAT(span->GetAttribute(credentio_tracing::kAttrOutputAssetSize),
              Optional(VariantWith<uint64_t>(17)));
}

TEST(ApplyByteInstructionsTracingTest, ErrorRecordsSpanStatus) {
  credentio_tracing::TestTracerFactory tracer_factory;
  AsyncContext context;
  context.SetExtension<credentio_tracing::TracerFactory>(
      std::shared_ptr<credentio_tracing::TracerFactory>(&tracer_factory,
                                                        [](void*) {}));

  riegeli::StringWriter<std::string> writer(
      "hello world", riegeli::StringWriterBase::Options().set_append(true));
  ABSL_ASSERT_OK(writer.status());
  writer.Close();

  EXPECT_THAT(ApplyByteInstructions({}, &writer, context),
              StatusIs(absl::StatusCode::kDataLoss));

  auto tracer =
      tracer_factory.GetTestTracer(credentio_tracing::kTracerByteInstruction);
  ASSERT_NE(tracer, nullptr);
  auto span = tracer->GetSpan(credentio_tracing::kSpanApplyByteInstructions);
  ASSERT_NE(span, nullptr);
  EXPECT_TRUE(span->ended());
  EXPECT_THAT(span->status(), StatusIs(absl::StatusCode::kDataLoss));
}

}  // namespace
}  // namespace credentio
