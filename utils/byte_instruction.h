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

#ifndef THIRD_PARTY_CREDENTIO_UTILS_BYTE_INSTRUCTION_H_
#define THIRD_PARTY_CREDENTIO_UTILS_BYTE_INSTRUCTION_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "absl/base/attributes.h"
#include "absl/base/nullability.h"
#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "async/async_context.h"
#include "riegeli/bytes/pullable_reader.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/types.h"
#include "riegeli/bytes/writer.h"

namespace credentio {

// A ByteInstruction is a single instruction for modifying a target asset.
// The instructions are applied in order and are based on the original asset.
struct ByteInstruction {
  enum class Operation {
    kInsert,   // Add the bytes in this instruction to the destination.
    kReplace,  // Overwrite the bytes in the destination with the bytes in this
               // instruction.
  };

  Operation operation;
  // The offset of the destination in the target asset, based on the start of
  // the asset before any adjustments are made.
  uint64_t offset;
  std::string bytes;

  bool operator==(const ByteInstruction& other) const {
    return operation == other.operation && offset == other.offset &&
           bytes == other.bytes;
  }
};

// Applies a series of byte instructions to a source reader, writing the
// modified content to a destination writer.
//
// Bytes are copied from `source` to `destination` based on instructions:
// - If `instruction.operation` is `kInsert`, `instruction.bytes` are inserted
//   at `instruction.offset`.
// - If `instruction.operation` is `kReplace`, `instruction.bytes` replace
//   `instruction.bytes.size()` bytes in `source` starting at
//   `instruction.offset`.
//
// After all instructions are applied, any remaining bytes in `source` are
// copied to `destination`.
//
// Returns an error if `source` or `destination` fail or if the wrong number of
// bytes are copied or if the instructions are not in ascending order.
absl::Status ApplyByteInstructions(
    riegeli::Reader* absl_nonnull source,
    absl::Span<const ByteInstruction> instructions,
    riegeli::Writer* absl_nonnull destination,
    const AsyncContext& context = AsyncContext());
// Does the same as above, but applies the instructions in place to the given
// writer.
absl::Status ApplyByteInstructions(
    absl::Span<const credentio::ByteInstruction> instructions,
    riegeli::Writer* absl_nonnull writer,
    const AsyncContext& context = AsyncContext());

// Calculates the number of bytes that will be written by ApplyByteInstructions.
uint64_t CalculateBytesWritten(
    absl::Span<const ByteInstruction> byte_instructions, uint64_t file_size,
    bool is_copy);

// Sorts byte instructions in ascending offset order, placing `kInsert`
// instructions before `kReplace` instructions when they share the same offset.
void SortByteInstructions(std::vector<ByteInstruction>& byte_instructions);

// A `riegeli::Reader` that provides a read-only virtual view of applying
// `instructions` to `source`, yielding the same byte stream that
// `ApplyByteInstructions(source, instructions, destination)` would write
// without mutating `source` or copying the asset.
//
// Both `source` and the underlying `ByteInstruction`s (along with their `bytes`
// strings) must outlive the `ByteInstructionReader`.
class ByteInstructionReader : public riegeli::PullableReader {
 public:
  ByteInstructionReader(riegeli::Reader* absl_nonnull source
                            ABSL_ATTRIBUTE_LIFETIME_BOUND,
                        absl::Span<const ByteInstruction> instructions
                            ABSL_ATTRIBUTE_LIFETIME_BOUND);

  ByteInstructionReader(ByteInstructionReader&&) = default;
  ByteInstructionReader& operator=(ByteInstructionReader&&) = default;

  bool SupportsRandomAccess() override {
    return source_ != nullptr && source_->SupportsRandomAccess();
  }
  bool SupportsRewind() override {
    return source_ != nullptr && source_->SupportsRewind();
  }
  bool SupportsSize() override { return true; }

 protected:
  bool PullBehindScratch(size_t recommended_length) override;
  bool CopyBehindScratch(riegeli::Position length,
                         riegeli::Writer& dest) override;
  bool SeekBehindScratch(riegeli::Position new_pos) override;
  std::optional<riegeli::Position> SizeImpl() override;

 private:
  struct Segment {
    uint64_t virtual_offset = 0;
    uint64_t length = 0;
    // For source segments (`bytes.data() == nullptr`), the starting offset in
    // `source_`.
    uint64_t source_offset = 0;
    // For `kReplace` instruction segments, the range in `source_` that was
    // replaced and should be verified as skippable.
    uint64_t source_skip_offset = 0;
    uint64_t source_skip_length = 0;
    // Non-null data pointer when this segment is backed by instruction bytes.
    absl::string_view bytes;
  };

  riegeli::Reader* source_ = nullptr;
  std::vector<Segment> segments_;
  size_t segment_index_ = 0;
  uint64_t total_size_ = 0;
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_UTILS_BYTE_INSTRUCTION_H_
