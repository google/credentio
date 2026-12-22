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

#include "formats/bmff/box_header.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/container/flat_hash_map.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "constants/labels.h"
#include "formats/bmff/constants.h"
#include "formats/bmff/xpath.h"
#include "formats/byte_range.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/writer.h"
#include "riegeli/endian/endian_reading.h"
#include "riegeli/endian/endian_writing.h"

namespace credentio {

namespace {

// Returns true if the given type is "uuid".
inline bool IsUuid(absl::string_view type) { return type == "uuid"; }

// ISOBMFF and QTFF define "meta" boxes differently. ISOBMFF defines it
// as a full box with flags and version (see 4.2 'Object Structure' in ISO/IEC
// 14496-12:2005), while QuickTime does not have such a full box structure.
// Here, we check the 8 bytes and see if it is the "hdlr" box, as defined by
// https://developer.apple.com/documentation/quicktime-file-format/metadata_atom.
bool IsQuickTimeMetaBox(const BmffBoxHeader& header, riegeli::Reader& input) {
  if (header.type != "meta") {
    return false;
  }
  // The next 8 bytes can be either:
  // (iso) [1 byte version + 3 bytes flags][4 byte size of next atom]
  // (qt)  [4 byte size of next atom      ][4 byte hdlr atom type   ]
  if (!input.Pull(header.header_size + 8)) {
    return false;
  }
  return absl::string_view(input.cursor() + header.header_size + 4, 4) ==
         "hdlr";
}

constexpr int kAtomTypeSize = 4;
constexpr int kVersionFlagsSize = 4;
constexpr int kSizeOf32BitSize = 4;
constexpr int kSizeOf64BitSize = 8;
constexpr uint64_t kMaxPurposeLength = 20;

bool ShouldWriteSize64Bits(uint64_t box_size) {
  return box_size > std::numeric_limits<uint32_t>::max();
}

bool ShouldWriteUserType(const BmffBox& box) { return IsUuid(box.type); }

bool ShouldWriteVersionFlags(const BmffBox& box) {
  return IsBmffFullBox(box.type) || IsUuid(box.type);
}

constexpr int kMaxBmffDepth = 64;

void SetInsertionPoint(std::optional<ByteRange> candidate, int64_t c2pa_offset,
                       std::optional<ByteRange>& result) {
  if (!candidate.has_value()) {
    // No candidate
    return;
  }

  if (!result.has_value()) {
    // No existing
    result = candidate;
    return;
  }

  if (c2pa_offset == -1) {
    // No C2PA range found yet, use the larger range
    if (result->length < candidate->length) {
      // Existing is smaller and no C2PA range to account for
      result = candidate;
    }
    return;
  }

  if (c2pa_offset >= candidate->offset &&
      c2pa_offset <= candidate->offset + candidate->length) {
    // C2PA is contained within the candidate, use it.
    result = candidate;
  }
}

absl::StatusOr<bool> CanOverwrite(const BmffBoxHeader& box) {
  if (box.type == "free") {
    // Free boxes are always overwritable.
    return true;
  }
  if (box.type != "uuid" || box.user_type != kC2paBmffBoxUuid) {
    // The only other overwritable box is a C2PA uuid box.
    return false;
  }
  if (box.purpose.empty()) {
    return absl::DataLossError("kUnexpectedEof; purpose");
  }

  if (box.purpose == kBmffC2paBoxPurposeMerkle) {
    // Merkle boxes are not overwritable, we replace them with a free box.
    return false;
  }
  if (box.purpose == kBmffC2paBoxPurposeUpdate) {
    // Update boxes are not overwritable, we remove them.
    return false;
  }

  // Original and Manifest boxes are overwritable.
  return true;
}

absl::StatusOr<bool> IterateOverBmffBoxesInternal(
    XPath* parent, riegeli::Reader& reader, uint64_t end_offset,
    BmffBoxProcessor processor,
    std::optional<BmffBoxPostProcessor> post_container_processor,
    int depth = 0) {
  if (depth > kMaxBmffDepth) {
    return absl::InvalidArgumentError("Too many nested BMFF boxes");
  }
  absl::flat_hash_map<std::string, int> count_by_type;
  while (reader.pos() < end_offset &&
         (parent == nullptr ||
          end_offset - reader.pos() >= kBmffMinSizeofBoxHeader) &&
         reader.Pull(1)) {
    BmffBoxHeader box;
    if (auto box_or = PeekBmffBoxHeader(reader); box_or.ok()) {
      box = std::move(box_or.value());
    } else {
      return box_or.status();
    }

    if (box.start > (std::numeric_limits<uint64_t>::max() - box.box_size)) {
      return reader.StatusOrAnnotate(
          absl::DataLossError("Final box offset exceeds uint64_t::max"));
    }
    uint64_t box_end_offset = box.start + box.box_size;

    // If the box extends beyond the end of the input, it's invalid.
    if (box_end_offset > end_offset) {
      if (parent == nullptr) {
        return reader.StatusOrAnnotate(
            absl::DataLossError("truncated BMFF box"));
      }
      return reader.StatusOrAnnotate(
          absl::DataLossError("sub-box extends beyond the parent"));
    }

    XPath xpath(parent, box.type);
    xpath.SetPosition(++count_by_type[box.type]);
    box.xpath = xpath.ToString();

    // If it fails during processing, we can't continue.
    bool continue_processing;
    if (auto result = processor(box); result.ok()) {
      continue_processing = *result;
    } else {
      return result.status();
    }
    if (!continue_processing) {
      return false;
    }

    if (reader.pos() < box_end_offset && box.IsContainerBox()) {
      const uint64_t payload_start =
          box.start + box.header_size + box.version_and_flags_size;
      if (reader.pos() < payload_start &&
          (!reader.Seek(payload_start) || reader.pos() != payload_start)) {
        return reader.StatusOrAnnotate(
            absl::DataLossError("truncated BMFF box"));
      }
      if (auto sub_continue_or = IterateOverBmffBoxesInternal(
              &xpath, reader, box_end_offset, processor,
              post_container_processor, depth + 1);
          sub_continue_or.ok()) {
        continue_processing = *sub_continue_or;
      } else {
        return sub_continue_or.status();
      }
      if (!continue_processing) {
        return false;
      }
      if (post_container_processor.has_value()) {
        ABSL_RETURN_IF_ERROR((*post_container_processor)(box));
      }
    }

    if (!reader.Seek(box_end_offset) || reader.pos() != box_end_offset) {
      return reader.StatusOrAnnotate(absl::DataLossError("truncated BMFF box"));
    }
  }
  if (!reader.ok()) {
    return reader.status();
  }
  if (parent != nullptr && reader.pos() < end_offset &&
      end_offset - reader.pos() >= kBmffMinSizeofBoxHeader) {
    return reader.StatusOrAnnotate(absl::DataLossError("truncated BMFF box"));
  }
  return true;
}

absl::Status IterateOverBmffBoxesImpl(
    riegeli::Reader& reader, BmffBoxProcessor processor,
    std::optional<BmffBoxPostProcessor> post_container_processor) {
  uint64_t end_offset =
      reader.SupportsSize()
          ? reader.Size().value_or(std::numeric_limits<uint64_t>::max())
          : std::numeric_limits<uint64_t>::max();
  return IterateOverBmffBoxesInternal(nullptr, reader, end_offset, processor,
                                      post_container_processor)
      .status();
}

}  // namespace

bool BmffBoxHeader::IsContainerBox() const {
  // This list mirrors the C2PA SDK's implementation:
  // https://github.com/contentauth/c2pa-rs/blob/main/sdk/src/asset_handlers/bmff_io.rs#L982.
  return type == "moov" || type == "trak" || type == "mdia" || type == "minf" ||
         type == "stbl" || type == "moof" || type == "traf" || type == "edts" ||
         type == "udta" || type == "dinf" || type == "tref" || type == "treg" ||
         type == "mvex" || type == "mfra" || type == "meta" || type == "schi";
}

absl::StatusOr<BmffBoxHeader> PeekBmffBoxHeader(riegeli::Reader& input) {
  BmffBoxHeader header;

  header.start = input.pos();

  if (!input.Pull(4)) {
    return input.StatusOrAnnotate(
        absl::DataLossError("kUnexpectedEof; box_size32"));
  }
  uint32_t box_size32 = riegeli::ReadBigEndian<uint32_t>(input.cursor());
  if (!input.Pull(8)) {
    return input.StatusOrAnnotate(absl::DataLossError("kUnexpectedEof; type"));
  }
  header.type.assign(input.cursor() + 4, 4);
  header.header_size = 8;

  if (box_size32 == 1) {
    if (!input.Pull(16)) {
      return input.StatusOrAnnotate(
          absl::DataLossError("kUnexpectedEof; box_size64"));
    }
    header.box_size = riegeli::ReadBigEndian<uint64_t>(input.cursor() + 8);
    header.header_size = 16;
  } else {
    header.box_size = box_size32;
  }

  if (header.box_size < kBmffMinSizeofBoxHeader) {
    // Unsupported box size.
    return input.StatusOrAnnotate(
        absl::DataLossError("kInvalidData; unsupported box size"));
  }

  if (IsUuid(header.type)) {
    if (!input.Pull(header.header_size + kBmffUserTypeSize)) {
      return input.StatusOrAnnotate(
          absl::DataLossError("kUnexpectedEof; user_type"));
    }
    header.user_type.assign(input.cursor() + header.header_size,
                            kBmffUserTypeSize);
    header.header_size += kBmffUserTypeSize;
  }
  if ((IsBmffFullBox(header.type) ||
       (IsUuid(header.type) && header.user_type == kC2paBmffBoxUuid)) &&
      !IsQuickTimeMetaBox(header, input)) {
    header.version_and_flags_size = 4;
    if (!input.Pull(header.header_size + 1)) {
      return input.StatusOrAnnotate(
          absl::DataLossError("kUnexpectedEof; version"));
    }
    header.version = static_cast<uint8_t>(input.cursor()[header.header_size]);
    if (!input.Pull(header.header_size + 4)) {
      return input.StatusOrAnnotate(
          absl::DataLossError("kUnexpectedEof; flags"));
    }
    header.flags.assign(input.cursor() + header.header_size + 1, 3);
  }
  if (header.box_size < header.header_size + header.version_and_flags_size) {
    return input.StatusOrAnnotate(
        absl::DataLossError("kInvalidData; box size too small for header"));
  }
  if (IsUuid(header.type) && header.user_type == kC2paBmffBoxUuid) {
    const uint64_t purpose_offset =
        header.header_size + header.version_and_flags_size;
    const size_t max_purpose_bytes = static_cast<size_t>(std::min<uint64_t>(
        header.box_size - purpose_offset, kMaxPurposeLength));
    if (max_purpose_bytes > 0) {
      if (!input.Pull(purpose_offset + max_purpose_bytes)) {
        return input.StatusOrAnnotate(
            absl::DataLossError("kUnexpectedEof; purpose"));
      }
      const char* purpose_start = input.cursor() + purpose_offset;
      if (const char* terminator = static_cast<const char*>(
              std::memchr(purpose_start, '\0', max_purpose_bytes));
          terminator != nullptr) {
        header.purpose.assign(purpose_start, terminator - purpose_start);
      }
    }
  }
  return header;
}

int64_t BmffBoxHeaderSize(const BmffBox& box) {
  uint64_t header_size = kSizeOf32BitSize + kAtomTypeSize;
  if (ShouldWriteUserType(box)) {
    header_size += kBmffUserTypeSize;
  }
  if (ShouldWriteVersionFlags(box)) {
    header_size += kVersionFlagsSize;
  }
  if (ShouldWriteSize64Bits(header_size + box.data_size)) {
    header_size += kSizeOf64BitSize;
  }
  return header_size;
}

absl::StatusOr<int64_t> WriteBmffBoxHeader(const BmffBox& box,
                                           riegeli::Writer& destination) {
  bool success = true;

  uint64_t header_size = BmffBoxHeaderSize(box);
  uint64_t box_size = header_size + box.data_size;
  bool should_write_size_64bits = ShouldWriteSize64Bits(box_size);
  uint32_t box_size32 = should_write_size_64bits ? 1 : box_size;

  success &= riegeli::WriteBigEndian<uint32_t>(box_size32, destination);
  success &= box.type.size() == kAtomTypeSize && destination.Write(box.type);
  if (should_write_size_64bits) {
    success &= riegeli::WriteBigEndian<uint64_t>(box_size, destination);
  }
  if (ShouldWriteUserType(box)) {
    success &= box.user_type.size() == kBmffUserTypeSize &&
               destination.Write(box.user_type);
  }
  if (ShouldWriteVersionFlags(box)) {
    success &= destination.WriteByte(box.version);
    success &= box.flags.size() == (kVersionFlagsSize - 1) &&
               destination.Write(box.flags);
  }
  if (!success) {
    return absl::InternalError("failed to write box header");
  }
  return header_size;
}

absl::StatusOr<std::vector<BmffBoxHeader>> ReadBmffBoxHeaders(
    riegeli::Reader& input) {
  std::vector<BmffBoxHeader> result;
  if (!input.Seek(0) || input.pos() != 0) {
    return input.StatusOrAnnotate(
        absl::DataLossError("failed to seek to start of input"));
  }
  auto result_status =
      IterateOverBmffBoxes(input, [&result](const BmffBoxHeader& box) {
        result.push_back(std::move(box));
        return true;
      });
  if (result_status.ok()) {
    return std::move(result);
  }
  return result_status;
}

absl::Status IterateOverBmffBoxes(riegeli::Reader& reader,
                                  BmffBoxProcessor processor) {
  return IterateOverBmffBoxesImpl(reader, processor, std::nullopt);
}

absl::Status IterateOverBmffBoxes(
    riegeli::Reader& reader, BmffBoxProcessor processor,
    BmffBoxPostProcessor post_container_processor) {
  return IterateOverBmffBoxesImpl(reader, processor, post_container_processor);
}

absl::StatusOr<ByteRange> LocateManifestInsertionPoint(
    riegeli::Reader& reader) {
  BmffManifestInsertionTracker tracker;
  ABSL_RETURN_IF_ERROR(IterateOverBmffBoxes(
      reader,
      [&reader, &tracker](const BmffBoxHeader& box) -> absl::StatusOr<bool> {
        ABSL_RETURN_IF_ERROR(tracker.ObserveBox(box));
        // We only care about the top level boxes, so skip all sub-boxes.
        reader.Seek(box.start + box.box_size);
        return !tracker.found_mdat_or_moov();
      }));
  std::optional<ByteRange> insertion_point = tracker.insertion_point();
  if (!insertion_point.has_value()) {
    return absl::InvalidArgumentError("no mdat/moov box found");
  }
  return *insertion_point;
}

absl::Status BmffManifestInsertionTracker::ObserveBox(
    const BmffBoxHeader& box) {
  if (!box.IsRootBox() || found_mdat_or_moov_) {
    return absl::OkStatus();
  }

  ABSL_ASSIGN_OR_RETURN(bool overwritable, CanOverwrite(box));
  if (!overwritable) {
    SetInsertionPoint(range_, c2pa_offset_, insertion_point_);
    range_ = std::nullopt;
    if (box.type == "mdat" || box.type == "moov") {
      SetInsertionPoint(ByteRange{.offset = box.start, .length = 0},
                        c2pa_offset_, insertion_point_);
      found_mdat_or_moov_ = true;
    }
    return absl::OkStatus();
  }

  if (box.type == "uuid") {
    c2pa_offset_ = box.start;
  }
  if (!range_.has_value()) {
    range_ = ByteRange{.offset = box.start, .length = 0};
  }
  range_->length += box.box_size;
  return absl::OkStatus();
}

std::optional<ByteRange> BmffManifestInsertionTracker::insertion_point() const {
  if (!found_mdat_or_moov_) {
    return std::nullopt;
  }
  return insertion_point_.value_or(ByteRange{.offset = 0, .length = 0});
}

}  // namespace credentio
