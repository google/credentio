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
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/algorithm/container.h"
#include "absl/base/nullability.h"
#include "absl/base/optimization.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "async/async_context.h"
#include "riegeli/base/chain.h"
#include "riegeli/base/types.h"
#include "riegeli/bytes/chain_reader.h"
#include "riegeli/bytes/copy_all.h"
#include "riegeli/bytes/pullable_reader.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/writer.h"
#include "tracing/labels.h"
#include "tracing/scoped_span.h"
#include "tracing/span.h"
#include "tracing/tracer_factory.h"

namespace credentio {

namespace {

constexpr uint64_t kBufferChunkSize = 1024 * 1024;  // 1 MiB

absl::Status ReadDataToBuffer(riegeli::Writer& writer, int64_t length,
                              riegeli::Chain& buffer) {
  // Create a reader at the current position of the writer.
  riegeli::Reader* reader = writer.ReadMode(writer.pos());
  if (reader == nullptr) {
    return writer.status();
  }

  // Read data from the reader to the buffer.
  if (!reader->ReadAndAppend(length, buffer)) {
    return reader->StatusOrAnnotate(
        absl::DataLossError("Failed to read data from buffer"));
  }

  return absl::OkStatus();
}

absl::Status WriteDataFromBuffer(riegeli::Chain& buffer, int64_t length,
                                 riegeli::Writer& writer) {
  // Create a reader for the buffer.
  riegeli::ChainReader cr(&buffer);

  // Copy data from the buffer directly to the writer without flattening across
  // Chain blocks.
  if (!cr.Copy(length, writer)) {
    ABSL_RETURN_IF_ERROR(writer.status());
    return cr.StatusOrAnnotate(
        absl::DataLossError("Failed to read data from buffer"));
  }

  buffer.RemovePrefix(length);

  return absl::OkStatus();
}

absl::Status MoveDataThroughBuffer(riegeli::Chain& buffer, int64_t length,
                                   riegeli::Writer& writer) {
  ABSL_RETURN_IF_ERROR(ReadDataToBuffer(writer, length, buffer));
  return WriteDataFromBuffer(buffer, length, writer);
}

absl::Status MoveDataThroughBuffer(riegeli::Chain& buffer,
                                   absl::string_view data,
                                   riegeli::Writer& writer) {
  buffer.Append(data);
  return WriteDataFromBuffer(buffer, data.size(), writer);
}

absl::Status PushData(riegeli::Writer& writer, riegeli::Chain& buffer,
                      int64_t end_position) {
  if (buffer.empty()) {
    // We didn't insert anything yet, so just seek
    if (!writer.Seek(end_position)) {
      return writer.StatusOrAnnotate(
          absl::DataLossError("Failed to seek writer"));
    }
    return absl::OkStatus();
  }

  uint64_t remaining_byte_count = end_position - writer.pos();

  while (remaining_byte_count > 0) {
    uint64_t count_to_move = std::min(kBufferChunkSize, remaining_byte_count);

    ABSL_RETURN_IF_ERROR(MoveDataThroughBuffer(buffer, count_to_move, writer));

    remaining_byte_count -= count_to_move;
  }
  return absl::OkStatus();
}

absl::Status ApplyByteInstructionsInternal(
    riegeli::Reader* absl_nonnull source,
    absl::Span<const ByteInstruction> instructions,
    riegeli::Writer* absl_nonnull destination) {
  if (!destination->is_open()) {
    return destination->StatusOrAnnotate(
        absl::FailedPreconditionError("Object closed"));
  }
  if (!destination->Seek(0)) {
    return absl::DataLossError("failed to seek to start of file");
  }

  ByteInstructionReader reader(source, instructions);
  ABSL_RETURN_IF_ERROR(reader.status());
  return riegeli::CopyAll(reader, *destination);
}

absl::Status ApplyByteInstructionsInternal(
    absl::Span<const credentio::ByteInstruction> instructions,
    riegeli::Writer* absl_nonnull writer) {
  if (!writer->Seek(0) || !writer->is_open()) {
    return absl::DataLossError("failed to seek to start of file");
  }

  if (instructions.empty()) {
    return absl::OkStatus();
  }

  if (!writer->Size().has_value()) {
    return absl::InvalidArgumentError("Writer does not have a size.");
  }

  uint64_t file_size = writer->Size().value();

  uint64_t min_next_offset = 0;
  bool requires_read_mode = false;
  for (const ByteInstruction& ins : instructions) {
    if (ins.offset < min_next_offset) {
      return absl::InvalidArgumentError(
          "Byte instruction offsets must be in ascending order");
    }
    if (ins.offset >= file_size) {
      min_next_offset = ins.offset;
      continue;
    }
    if (ins.operation == credentio::ByteInstruction::Operation::kInsert) {
      if (!ins.bytes.empty()) {
        requires_read_mode = true;
      }
      min_next_offset = ins.offset;
    } else if (ins.operation ==
               credentio::ByteInstruction::Operation::kReplace) {
      min_next_offset = ins.offset + std::min<uint64_t>(ins.bytes.size(),
                                                        file_size - ins.offset);
    }
  }
  if (requires_read_mode && !writer->SupportsReadMode()) {
    return absl::InvalidArgumentError("Writer does not support read mode.");
  }

  riegeli::Chain buffer;
  uint64_t instruction_index = 0;

  while (writer->pos() < file_size && instruction_index < instructions.size()) {
    const ByteInstruction& ins = instructions[instruction_index];
    if (ins.offset >= file_size) {
      // Next instruction is at or past the end of the file.
      break;
    }

    // Process enough data to reach the instruction offset.
    ABSL_RETURN_IF_ERROR(PushData(*writer, buffer, ins.offset));

    if (ins.operation == credentio::ByteInstruction::Operation::kInsert) {
      // Insert operations do not impact the current offset, just add to the
      // buffer.
      buffer.Append(ins.bytes);
    } else if (ins.operation ==
               credentio::ByteInstruction::Operation::kReplace) {
      if (buffer.empty()) {
        // If the buffer is empty, we can write the data directly to the writer.
        if (!writer->Write(ins.bytes)) {
          return writer->status();
        }
      } else {
        // If the buffer is not empty, we need to move the data through the
        // buffer.
        ABSL_RETURN_IF_ERROR(MoveDataThroughBuffer(buffer, ins.bytes, *writer));
      }
    }

    ++instruction_index;
  }

  // Process all remaining data up to the end of the file.
  if (writer->pos() < file_size) {
    ABSL_RETURN_IF_ERROR(PushData(*writer, buffer, file_size));
  }
  if (!buffer.empty()) {
    // Write any remaining data in the buffer.
    if (!writer->Write(std::move(buffer))) {
      return writer->status();
    }
  }

  // Write any remaining instructions.
  while (instruction_index < instructions.size()) {
    if (!writer->Write(instructions[instruction_index].bytes)) {
      return writer->status();
    }
    ++instruction_index;
  }

  return absl::OkStatus();
}

}  // namespace

absl::Status ApplyByteInstructions(
    riegeli::Reader* absl_nonnull source,
    absl::Span<const ByteInstruction> instructions,
    riegeli::Writer* absl_nonnull destination, const AsyncContext& context) {
  auto tracer = credentio_tracing::GetTracer(
      credentio_tracing::kTracerByteInstruction, context);
  credentio_tracing::ScopedSpan span(
      tracer->StartSpan(credentio_tracing::kSpanApplyByteInstructions));
  uint64_t input_size = source->SupportsSize() ? source->Size().value_or(0) : 0;
  span->SetAttribute(credentio_tracing::kAttrInputAssetSize, input_size);
  span->SetAttribute(
      credentio_tracing::kAttrBytesWritten,
      CalculateBytesWritten(instructions, input_size, /*is_copy=*/true));

  absl::Status status =
      ApplyByteInstructionsInternal(source, instructions, destination);

  uint64_t output_size = destination->pos();
  span->SetAttribute(credentio_tracing::kAttrOutputAssetSize, output_size);
  span.SetStatus(status);
  return status;
}

absl::Status ApplyByteInstructions(
    absl::Span<const credentio::ByteInstruction> instructions,
    riegeli::Writer* absl_nonnull writer, const AsyncContext& context) {
  auto tracer = credentio_tracing::GetTracer(
      credentio_tracing::kTracerByteInstruction, context);
  credentio_tracing::ScopedSpan span(
      tracer->StartSpan(credentio_tracing::kSpanApplyByteInstructions));
  uint64_t input_size =
      writer->SupportsRandomAccess() ? writer->Size().value_or(0) : 0;
  span->SetAttribute(credentio_tracing::kAttrInputAssetSize, input_size);
  span->SetAttribute(
      credentio_tracing::kAttrBytesWritten,
      CalculateBytesWritten(instructions, input_size, /*is_copy=*/false));

  absl::Status status = ApplyByteInstructionsInternal(instructions, writer);

  uint64_t output_size =
      instructions.empty() ? input_size : static_cast<uint64_t>(writer->pos());
  span->SetAttribute(credentio_tracing::kAttrOutputAssetSize, output_size);
  span.SetStatus(status);
  return status;
}

uint64_t CalculateBytesWritten(
    absl::Span<const ByteInstruction> byte_instructions, uint64_t file_size,
    bool is_copy) {
  uint64_t sum_replace_before_insert = 0;
  uint64_t sum_insert = 0;
  std::optional<uint64_t> first_insert_offset =
      is_copy ? std::make_optional<uint64_t>(0) : std::nullopt;

  for (const auto& byte_instruction : byte_instructions) {
    if (byte_instruction.offset >= file_size) {
      // Instructions at or past the end of the original file do not replace
      // any existing bytes; they are simply appended to the destination.
      sum_insert += byte_instruction.bytes.size();
    } else if (byte_instruction.operation ==
               ByteInstruction::Operation::kReplace) {
      if (!first_insert_offset.has_value()) {
        sum_replace_before_insert += byte_instruction.bytes.size();
      }
    } else if (byte_instruction.operation ==
               ByteInstruction::Operation::kInsert) {
      sum_insert += byte_instruction.bytes.size();
      if (!first_insert_offset.has_value()) {
        first_insert_offset = byte_instruction.offset;
      }
    }
  }

  uint64_t bytes_shifted = 0;
  if (!first_insert_offset.has_value() || *first_insert_offset >= file_size) {
    bytes_shifted = 0;
  } else {
    bytes_shifted = file_size - *first_insert_offset;
  }

  return bytes_shifted + sum_insert + sum_replace_before_insert;
}

void SortByteInstructions(std::vector<ByteInstruction>& byte_instructions) {
  absl::c_stable_sort(byte_instructions, [](const ByteInstruction& a,
                                            const ByteInstruction& b) {
    if (a.offset != b.offset) {
      return a.offset < b.offset;
    }
    return a.operation == ByteInstruction::Operation::kInsert &&
           b.operation == ByteInstruction::Operation::kReplace;
  });
}

ByteInstructionReader::ByteInstructionReader(
    riegeli::Reader* absl_nonnull source,
    absl::Span<const ByteInstruction> instructions)
    : source_(source) {
  if (!source_->is_open()) {
    Fail(source_->StatusOrAnnotate(
        absl::FailedPreconditionError("Object closed")));
    return;
  }
  if (!source_->Seek(0)) {
    Fail(source_->StatusOrAnnotate(
        absl::DataLossError("failed to seek to start of file")));
    return;
  }
  if (!source_->SupportsSize() || !source_->Size().has_value()) {
    Fail(absl::InvalidArgumentError("Source does not have a size."));
    return;
  }
  // Supports both newer Riegeli (`HintReadAll()`) and older Riegeli
  // (`SetReadAllHint(true)`) pinned in MODULE.bazel.
  [](auto& r) {
    if constexpr (requires { r.HintReadAll(); }) {
      r.HintReadAll();
    } else {
      r.SetReadAllHint(true);
    }
  }(*source_);

  const uint64_t file_size = source_->Size().value_or(0);
  uint64_t source_pos = 0;
  uint64_t virtual_pos = 0;
  size_t instruction_index = 0;

  segments_.reserve(instructions.size() * 2 + 1);

  auto push_segment = [&](Segment segment) -> bool {
    if (segment.length > std::numeric_limits<uint64_t>::max() - virtual_pos) {
      FailOverflow();
      return false;
    }
    segment.virtual_offset = virtual_pos;
    virtual_pos += segment.length;
    segments_.push_back(segment);
    return true;
  };

  while (source_pos < file_size && instruction_index < instructions.size()) {
    const ByteInstruction& ins = instructions[instruction_index];
    if (ins.offset < source_pos) {
      Fail(absl::InvalidArgumentError(
          "Byte instruction offsets must be in ascending order"));
      return;
    }
    if (ins.offset >= file_size) {
      break;
    }

    if (source_pos < ins.offset) {
      const uint64_t copy_len = ins.offset - source_pos;
      if (!push_segment(Segment{
              .length = copy_len,
              .source_offset = source_pos,
          })) {
        return;
      }
      source_pos += copy_len;
    }

    uint64_t bytes_to_skip = 0;
    if (ins.operation == ByteInstruction::Operation::kReplace) {
      bytes_to_skip =
          std::min<uint64_t>(ins.bytes.size(), file_size - source_pos);
    }

    if (!ins.bytes.empty()) {
      if (!push_segment(Segment{
              .length = ins.bytes.size(),
              .source_skip_offset = source_pos,
              .source_skip_length = bytes_to_skip,
              .bytes = ins.bytes,
          })) {
        return;
      }
    }

    source_pos += bytes_to_skip;
    ++instruction_index;
  }

  if (source_pos < file_size) {
    const uint64_t rem = file_size - source_pos;
    if (!push_segment(Segment{
            .length = rem,
            .source_offset = source_pos,
        })) {
      return;
    }
  }

  uint64_t min_next_offset = source_pos;
  while (instruction_index < instructions.size()) {
    const ByteInstruction& ins = instructions[instruction_index];
    if (ins.offset < min_next_offset) {
      Fail(absl::InvalidArgumentError(
          "Byte instruction offsets must be in ascending order"));
      return;
    }
    min_next_offset = ins.offset;
    if (!ins.bytes.empty()) {
      if (!push_segment(Segment{
              .length = ins.bytes.size(),
              .bytes = ins.bytes,
          })) {
        return;
      }
    }
    ++instruction_index;
  }

  total_size_ = virtual_pos;
}

bool ByteInstructionReader::PullBehindScratch(size_t recommended_length) {
  if (ABSL_PREDICT_FALSE(!ok())) return false;
  const riegeli::Position current_pos = limit_pos();
  if (current_pos >= total_size_) {
    set_buffer();
    return false;
  }

  while (segment_index_ < segments_.size() &&
         current_pos >= segments_[segment_index_].virtual_offset +
                            segments_[segment_index_].length) {
    ++segment_index_;
  }
  if (ABSL_PREDICT_FALSE(segment_index_ >= segments_.size())) {
    set_buffer();
    return false;
  }

  const Segment& seg = segments_[segment_index_];
  const uint64_t offset_in_seg = current_pos - seg.virtual_offset;
  const uint64_t remaining_in_seg = seg.length - offset_in_seg;

  if (seg.bytes.data() != nullptr) {
    if (offset_in_seg == 0 && seg.source_skip_length > 0) {
      if (source_->pos() != seg.source_skip_offset &&
          !source_->Seek(seg.source_skip_offset)) {
        return Fail(source_->StatusOrAnnotate(
            absl::DataLossError("Unexpected EOF while copying source data")));
      }
      if (!source_->Skip(seg.source_skip_length)) {
        return Fail(source_->StatusOrAnnotate(
            absl::DataLossError("Unexpected EOF while skipping source data")));
      }
    }
    set_buffer(seg.bytes.data() + offset_in_seg, remaining_in_seg);
    move_limit_pos(remaining_in_seg);
    return true;
  }

  const uint64_t target_source_pos = seg.source_offset + offset_in_seg;
  if (source_->pos() != target_source_pos) {
    if (!source_->Seek(target_source_pos)) {
      return Fail(source_->StatusOrAnnotate(
          absl::DataLossError("Unexpected EOF while copying source data")));
    }
  }
  if (!source_->Pull(1)) {
    return Fail(source_->StatusOrAnnotate(
        absl::DataLossError("Unexpected EOF while copying source data")));
  }

  const size_t chunk =
      std::min<uint64_t>(source_->available(), remaining_in_seg);
  set_buffer(source_->cursor(), chunk);
  source_->move_cursor(chunk);
  move_limit_pos(chunk);
  return true;
}

bool ByteInstructionReader::CopyBehindScratch(riegeli::Position length,
                                              riegeli::Writer& dest) {
  if (available() > 0) {
    const size_t to_write =
        static_cast<size_t>(std::min<riegeli::Position>(length, available()));
    const absl::string_view data(cursor(), to_write);
    move_cursor(to_write);
    if (ABSL_PREDICT_FALSE(!dest.Write(data))) return false;
    length -= to_write;
  }

  while (length > 0) {
    if (ABSL_PREDICT_FALSE(!ok())) return false;
    const riegeli::Position current_pos = limit_pos();
    if (current_pos >= total_size_) {
      set_buffer();
      return false;
    }

    while (segment_index_ < segments_.size() &&
           current_pos >= segments_[segment_index_].virtual_offset +
                              segments_[segment_index_].length) {
      ++segment_index_;
    }
    if (ABSL_PREDICT_FALSE(segment_index_ >= segments_.size())) {
      set_buffer();
      return false;
    }

    const Segment& seg = segments_[segment_index_];
    const uint64_t offset_in_seg = current_pos - seg.virtual_offset;
    const uint64_t remaining_in_seg = seg.length - offset_in_seg;
    const uint64_t chunk = std::min<uint64_t>(length, remaining_in_seg);

    if (seg.bytes.data() != nullptr) {
      if (offset_in_seg == 0 && seg.source_skip_length > 0) {
        if (source_->pos() != seg.source_skip_offset &&
            !source_->Seek(seg.source_skip_offset)) {
          return Fail(source_->StatusOrAnnotate(
              absl::DataLossError("Unexpected EOF while copying source data")));
        }
        if (!source_->Skip(seg.source_skip_length)) {
          return Fail(source_->StatusOrAnnotate(absl::DataLossError(
              "Unexpected EOF while skipping source data")));
        }
      }
      set_buffer();
      move_limit_pos(chunk);
      if (ABSL_PREDICT_FALSE(
              !dest.Write(seg.bytes.substr(static_cast<size_t>(offset_in_seg),
                                           static_cast<size_t>(chunk))))) {
        return false;
      }
      length -= chunk;
      continue;
    }

    const uint64_t target_source_pos = seg.source_offset + offset_in_seg;
    if (source_->pos() != target_source_pos &&
        !source_->Seek(target_source_pos)) {
      return Fail(source_->StatusOrAnnotate(
          absl::DataLossError("Unexpected EOF while copying source data")));
    }
    set_buffer();
    const riegeli::Position source_pos_before = source_->pos();
    if (ABSL_PREDICT_FALSE(!source_->Copy(chunk, dest))) {
      move_limit_pos(source_->pos() - source_pos_before);
      if (!dest.ok()) return false;
      return Fail(source_->StatusOrAnnotate(
          absl::DataLossError("Unexpected EOF while copying source data")));
    }
    move_limit_pos(chunk);
    length -= chunk;
  }
  return true;
}

bool ByteInstructionReader::SeekBehindScratch(riegeli::Position new_pos) {
  if (ABSL_PREDICT_FALSE(!ok())) return false;
  if (new_pos >= total_size_) {
    segment_index_ = segments_.size();
    set_limit_pos(total_size_);
    set_buffer();
    return new_pos == total_size_;
  }

  auto it = std::upper_bound(segments_.begin(), segments_.end(), new_pos,
                             [](uint64_t pos, const Segment& seg) {
                               return pos < seg.virtual_offset;
                             });
  if (it != segments_.begin()) {
    --it;
  }
  segment_index_ = static_cast<size_t>(it - segments_.begin());

  const Segment& seg = segments_[segment_index_];
  const size_t offset_in_seg =
      static_cast<size_t>(new_pos - seg.virtual_offset);
  if (seg.bytes.data() != nullptr && seg.source_skip_length == 0) {
    set_buffer(seg.bytes.data(), seg.bytes.size(), offset_in_seg);
    set_limit_pos(seg.virtual_offset + seg.length);
    return true;
  }

  set_buffer();
  set_limit_pos(new_pos);
  return true;
}

std::optional<riegeli::Position> ByteInstructionReader::SizeImpl() {
  if (ABSL_PREDICT_FALSE(!ok())) return std::nullopt;
  return total_size_;
}

}  // namespace credentio
