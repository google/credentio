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

#include "formats/bmff/embedder.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "constants/labels.h"
#include "formats/bmff/box_header.h"
#include "formats/bmff/hasher.h"
#include "formats/bmff/offset_adjustment.h"
#include "formats/byte_range.h"
#include "proto/bmff_based_hash_assertion.pb.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/string_writer.h"
#include "riegeli/bytes/writer.h"
#include "riegeli/endian/endian_writing.h"
#include "utils/byte_instruction.h"

namespace credentio {

namespace {

constexpr absl::string_view kZeroFlags("\x00\x00\x00", 3);
constexpr absl::string_view kC2paBoxPurpose = "manifest";
constexpr uint64_t kCreateFreeBoxThreshold = 30;

BmffBox C2paBmffBoxHeader(uint64_t manifest_store_size) {
  return BmffBox{
      .type = "uuid",
      .user_type = std::string(kC2paBmffBoxUuid),
      .flags = std::string(kZeroFlags),
      // Nul-terminated purpose + 8-byte merkle offset + manifest_store.
      .data_size = kC2paBoxPurpose.size() + 1 + 8 + manifest_store_size,
  };
}

bool BoxHasOffsets(absl::string_view type) {
  return type == "stco" || type == "saio" || type == "co64" || type == "iloc";
}

// Adjusts the offsets in the given box by adding the size of the manifest
// store and writes it to the destination.
absl::Status FixOffsets(const BmffBoxHeader& box_header,
                        riegeli::Reader& source, uint64_t byte_adjustment,
                        riegeli::Writer& destination) {
  ABSL_ASSIGN_OR_RETURN(
      int64_t written_header_size,
      WriteBmffBoxHeader(
          BmffBox{
              .type = box_header.type,
              .user_type = box_header.user_type,
              .version = box_header.version,
              .flags = box_header.flags,
              // The box_size includes the header size, the write method expects
              // only the data size.
              .data_size = box_header.box_size - box_header.header_size -
                           box_header.version_and_flags_size,
          },
          destination));
  // Since we didn't read the header from the source, we need to skip over those
  // bytes.
  if (!source.Seek(box_header.start + written_header_size)) {
    return absl::DataLossError("failed to skip header size");
  }

  if (box_header.type == "iloc") {
    ABSL_ASSIGN_OR_RETURN(IlocBox box, ParseIloc(source, box_header));
    AdjustOffsets(box, byte_adjustment);
    return SerializeIloc(box, box_header, destination);
  }

  if (box_header.type == "stco") {
    ABSL_ASSIGN_OR_RETURN(StcoBox box, ParseStco(source));
    AdjustOffsets(box, byte_adjustment);
    return SerializeStco(box, destination);
  }

  if (box_header.type == "co64") {
    ABSL_ASSIGN_OR_RETURN(Co64Box box, ParseCo64(source));
    AdjustOffsets(box, byte_adjustment);
    return SerializeCo64(box, destination);
  }

  if (box_header.type == "saio") {
    ABSL_ASSIGN_OR_RETURN(SaioBox box, ParseSaio(source, box_header));
    AdjustOffsets(box, byte_adjustment);
    return SerializeSaio(box, box_header, destination);
  }

  return absl::InvalidArgumentError(
      absl::StrCat("Unexpected box type for offset fixing: ", box_header.type));
}

absl::Status ProcessC2paAtom(const BmffBoxHeader& box,
                             const ByteRange& insertion_point,
                             std::vector<ByteInstruction>& byte_instructions) {
  if (box.start >= insertion_point.offset &&
      box.start + box.box_size <=
          insertion_point.offset + insertion_point.length) {
    // This box is completely within the insertion point, it will be handled by
    // the instruction which inserts the manifest store.
    return absl::OkStatus();
  }

  // Just convert any other C2PA atom outside of the insertion point to a free
  // box.
  std::string free_box;
  riegeli::StringWriter<> free_box_writer(&free_box);
  ABSL_RETURN_IF_ERROR(CreateFreeBox(box.box_size, free_box_writer));
  if (!free_box_writer.Close()) {
    return absl::InternalError("failed to close string writer");
  }

  byte_instructions.push_back(
      ByteInstruction{.operation = ByteInstruction::Operation::kReplace,
                      .offset = box.start,
                      .bytes = std::move(free_box)});

  return absl::OkStatus();
}

// Wraps the manifest store in an atom.
absl::StatusOr<std::string> WrapManifestStoreInAtom(
    absl::string_view manifest_store) {
  std::string atom;
  riegeli::StringWriter writer(&atom);
  ABSL_RETURN_IF_ERROR(WriteC2paBmff(manifest_store, writer));
  if (!writer.Close()) {
    return absl::InternalError("failed to close string writer");
  }
  return std::move(atom);
}

}  // namespace

absl::StatusOr<BmffInspectionResult> BmffEmbedder::InspectMetadata(
    riegeli::Reader& source, bool can_replace_manifest) const {
  if (!source.SupportsSize()) {
    return absl::InvalidArgumentError(
        "manifest store not embedded: source does not support size");
  }
  if (!source.Seek(0) || source.pos() != 0) {
    return absl::InvalidArgumentError("cannot seek to start of input");
  }

  BmffInspectionResult result;
  BmffManifestInsertionTracker insertion_tracker;
  int container_depth = 0;

  absl::Status iterate_status = IterateOverBmffBoxes(
      source,
      [&](const BmffBoxHeader& box) -> absl::StatusOr<bool> {
        ABSL_RETURN_IF_ERROR(insertion_tracker.ObserveBox(box));

        if (box.type == "uuid" && box.user_type == kC2paBmffBoxUuid) {
          result.c2pa_boxes.push_back(box);
          source.Seek(box.start + box.box_size);
          return true;
        }

        if (BoxHasOffsets(box.type)) {
          result.offset_boxes.push_back(box);
        }

        if (box.IsContainerBox() && source.pos() < box.start + box.box_size) {
          ++container_depth;
        }
        return true;
      },
      [&](const BmffBoxHeader&) -> absl::Status {
        --container_depth;
        return absl::OkStatus();
      });
  if (!iterate_status.ok()) {
    if (container_depth == 0 && !insertion_tracker.found_mdat_or_moov()) {
      return absl::Status(iterate_status.code(),
                          absl::StrCat(iterate_status.message(),
                                       "; locating manifest insertion point"));
    }
    return iterate_status;
  }

  result.insertion_point = insertion_tracker.insertion_point();

  if (!can_replace_manifest && !result.c2pa_boxes.empty()) {
    return absl::AlreadyExistsError(
        "C2PA chunk already exists, but no `opened` action was provided");
  }

  return result;
}

absl::StatusOr<std::vector<ByteInstruction>>
BmffEmbedder::GenerateByteInstructions(
    riegeli::Reader& source, const BmffInspectionResult& inspection_result,
    uint64_t manifest_store_size, const ByteRange& insertion_point) const {
  uint64_t c2pa_atom_size = CalculateC2paSizeBmff(manifest_store_size);
  uint64_t bytes_needed_to_add = insertion_point.length >= c2pa_atom_size
                                     ? 0
                                     : c2pa_atom_size - insertion_point.length;

  std::vector<ByteInstruction> byte_instructions;
  for (const BmffBoxHeader& box : inspection_result.c2pa_boxes) {
    ABSL_RETURN_IF_ERROR(
        ProcessC2paAtom(box, insertion_point, byte_instructions));
  }

  if (bytes_needed_to_add > 0) {
    for (const BmffBoxHeader& box : inspection_result.offset_boxes) {
      if (!source.Seek(box.start) || source.pos() != box.start) {
        return absl::InternalError("failed to seek to box start");
      }

      ByteInstruction byte_instruction{
          .operation = ByteInstruction::Operation::kReplace,
          .offset = box.start};

      riegeli::StringWriter<> writer(&byte_instruction.bytes);
      ABSL_RETURN_IF_ERROR(
          FixOffsets(box, source, bytes_needed_to_add, writer));
      if (!writer.Close()) {
        return absl::InternalError("failed to close string writer");
      }

      byte_instructions.push_back(std::move(byte_instruction));
    }
  }

  SortByteInstructions(byte_instructions);
  return byte_instructions;
}

absl::StatusOr<std::vector<ByteInstruction>>
BmffEmbedder::GenerateByteInstructionsAndHash(
    riegeli::Reader& source, const BmffInspectionResult& inspection_result,
    uint64_t manifest_store_size, const ByteRange& insertion_point,
    BmffBasedHashAssertion& assertion) const {
  ABSL_ASSIGN_OR_RETURN(
      std::vector<ByteInstruction> byte_instructions,
      GenerateByteInstructions(source, inspection_result, manifest_store_size,
                               insertion_point));

  std::vector<ByteInstruction> hash_instructions = byte_instructions;
  std::string placeholder_manifest(manifest_store_size, '\0');
  ABSL_RETURN_IF_ERROR(GenerateManifestStoreInstructions(
      insertion_point, placeholder_manifest, hash_instructions));
  SortByteInstructions(hash_instructions);

  ByteInstructionReader virtual_reader(&source, hash_instructions);
  ABSL_RETURN_IF_ERROR(DigestBmff(virtual_reader, assertion));

  return byte_instructions;
}

absl::StatusOr<std::vector<ByteInstruction>> BmffEmbedder::Inspect(
    riegeli::Reader& source, uint64_t manifest_store_size,
    const ByteRange& insertion_point, bool can_replace_manifest) const {
  ABSL_ASSIGN_OR_RETURN(BmffInspectionResult inspection_result,
                        InspectMetadata(source, can_replace_manifest));
  return GenerateByteInstructions(source, inspection_result,
                                  manifest_store_size, insertion_point);
}

absl::StatusOr<std::vector<ByteInstruction>> BmffEmbedder::InspectAndHash(
    riegeli::Reader& source, uint64_t manifest_store_size,
    const ByteRange& insertion_point, bool can_replace_manifest,
    BmffBasedHashAssertion& assertion) const {
  ABSL_ASSIGN_OR_RETURN(BmffInspectionResult inspection_result,
                        InspectMetadata(source, can_replace_manifest));
  return GenerateByteInstructionsAndHash(source, inspection_result,
                                         manifest_store_size, insertion_point,
                                         assertion);
}

absl::Status GenerateManifestStoreInstructions(
    const ByteRange& insertion_point, absl::string_view manifest_store,
    std::vector<ByteInstruction>& byte_instructions,
    bool client_supplied_hard_binding) {
  // Wrap the manifest store in an atom.
  ABSL_ASSIGN_OR_RETURN(std::string manifest_atom,
                        WrapManifestStoreInAtom(manifest_store));

  if (client_supplied_hard_binding &&
      insertion_point.length < manifest_atom.size()) {
    return absl::ResourceExhaustedError(absl::StrCat(
        "not enough space to embed C2PA manifest with client-supplied hard "
        "binding (insertion_point.length=",
        insertion_point.length, ", manifest_atom.size=", manifest_atom.size(),
        "); skipping embedding to avoid byte shifting"));
  }

  if (insertion_point.length == 0) {
    // No overwritable bytes, only insert.
    byte_instructions.push_back(
        {.operation = ByteInstruction::Operation::kInsert,
         .offset = insertion_point.offset,
         .bytes = std::move(manifest_atom)});
    return absl::OkStatus();
  }

  if (insertion_point.length == manifest_atom.size()) {
    // The atom fits exactly, just overwrite.
    byte_instructions.push_back(
        {.operation = ByteInstruction::Operation::kReplace,
         .offset = insertion_point.offset,
         .bytes = std::move(manifest_atom)});
    return absl::OkStatus();
  }

  if (insertion_point.length < manifest_atom.size()) {
    // Not enough space, overwrite the initial data, insert the
    // remaining.
    byte_instructions.push_back(
        {.operation = ByteInstruction::Operation::kReplace,
         .offset = insertion_point.offset,
         .bytes = manifest_atom.substr(0, insertion_point.length)});
    byte_instructions.push_back(
        {.operation = ByteInstruction::Operation::kInsert,
         .offset = insertion_point.offset + insertion_point.length,
         .bytes = manifest_atom.substr(insertion_point.length)});
    return absl::OkStatus();
  }

  // More than enough space
  uint64_t manifest_size = manifest_atom.size();
  uint64_t padding_size = insertion_point.length - manifest_size;

  if (padding_size < kCreateFreeBoxThreshold) {
    // Minor amount of remaining space, just pad with \0.
    ABSL_ASSIGN_OR_RETURN(
        manifest_atom,
        WrapManifestStoreInAtom(absl::StrCat(
            manifest_store,
            std::string(static_cast<size_t>(padding_size), '\0'))));
    byte_instructions.push_back(
        {.operation = ByteInstruction::Operation::kReplace,
         .offset = insertion_point.offset,
         .bytes = std::move(manifest_atom)});
    return absl::OkStatus();
  }

  // Significant amount of remaining space, create a free box.
  std::string free_box;
  riegeli::StringWriter<> free_box_writer(&free_box);
  ABSL_RETURN_IF_ERROR(CreateFreeBox(padding_size, free_box_writer));
  if (!free_box_writer.Close()) {
    return absl::InternalError("failed to close string writer");
  }

  byte_instructions.push_back(
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = insertion_point.offset,
       .bytes = std::move(manifest_atom)});
  byte_instructions.push_back(
      {.operation = ByteInstruction::Operation::kReplace,
       .offset = insertion_point.offset + manifest_size,
       .bytes = std::move(free_box)});

  return absl::OkStatus();
}

int64_t CalculateC2paSizeBmff(uint64_t manifest_store_size) {
  BmffBox box = C2paBmffBoxHeader(manifest_store_size);
  return BmffBoxHeaderSize(box) + box.data_size;
}

absl::Status WriteC2paBmff(absl::string_view manifest_store,
                           riegeli::Writer& output) {
  bool failed = false;
  ABSL_RETURN_IF_ERROR(
      WriteBmffBoxHeader(C2paBmffBoxHeader(manifest_store.size()), output)
          .status());
  failed |= !output.Write(kC2paBoxPurpose);
  failed |= !output.WriteByte(0);
  failed |= !riegeli::WriteBigEndian<uint64_t>(0, output);
  failed |= !output.Write(manifest_store);
  if (failed) {
    return absl::InternalError("manifest store not embedded: write failed");
  }
  return absl::OkStatus();
}

absl::Status CreateFreeBox(uint64_t size, riegeli::Writer& output) {
  if (size < 8) {
    return absl::InvalidArgumentError(
        absl::StrCat("Invalid free box size: ", size));
  }

  uint64_t data_size = 0;
  if (size > std::numeric_limits<uint32_t>::max()) {
    data_size = size - 16;
  } else {
    data_size = size - 8;
  }

  ABSL_RETURN_IF_ERROR(
      WriteBmffBoxHeader(BmffBox{.type = "free", .data_size = data_size},
                         output)
          .status());

  uint64_t remaining_padding = data_size;
  constexpr size_t kChunkSize = 64 * 1024;  // 64 KiB
  std::string zero_chunk(kChunkSize, '\0');
  while (remaining_padding > 0) {
    size_t write_size = std::min<uint64_t>(remaining_padding, kChunkSize);
    if (!output.Write(absl::string_view(zero_chunk).substr(0, write_size))) {
      return absl::InternalError("manifest store not embedded: write failed");
    }
    remaining_padding -= write_size;
  }

  return absl::OkStatus();
}

}  // namespace credentio
