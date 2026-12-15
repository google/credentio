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

#include "formats/zip/content_type_stream_util.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

#include "absl/base/nullability.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/strings/substitute.h"
#include "formats/zip/constants.h"
#include "formats/zip/crc.h"
#include "formats/zip/reader.h"
#include "formats/zip/zlib_util.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/types.h"
#include "riegeli/bytes/writer.h"
#include "riegeli/endian/endian_reading.h"
#include "riegeli/endian/endian_writing.h"

namespace credentio {
namespace {

constexpr uint16_t kDeflateCompressionMethod = 8;

// Checks if the file is compressed using DEFLATE algorithm.
absl::StatusOr<bool> IsFileDeflated(riegeli::Reader* absl_nonnull source,
                                    const ZipReader::FileEntry& entry) {
  // Seek to the compression method field in the local file header.
  source->Seek(entry.local_file_header_offset + 8);
  ABSL_RETURN_IF_ERROR(source->status());
  uint16_t compression_method;
  riegeli::ReadLittleEndian<uint16_t>(*source, compression_method);
  ABSL_RETURN_IF_ERROR(source->status());
  return compression_method == kDeflateCompressionMethod;
}

}  // namespace

absl::StatusOr<ContentTypesStream> ReadContentTypesStream(
    riegeli::Reader* absl_nonnull source,
    const ZipReader::FileEntry& content_types_file_entry) {
  const uint64_t length = content_types_file_entry.file_range.length;
  // Content Types file is typically very small. Cap it at 10 MB.
  constexpr uint64_t kMaxContentTypesSize = 10 * 1024 * 1024;
  if (length > kMaxContentTypesSize) {
    return absl::InvalidArgumentError(
        "Content types stream size exceeds maximum limit.");
  }
  std::optional<riegeli::Position> source_size = source->Size();
  if (source_size.has_value() && length > *source_size) {
    return absl::InvalidArgumentError(
        "Content types stream length exceeds source size.");
  }
  source->Seek(content_types_file_entry.file_range.offset);
  ABSL_RETURN_IF_ERROR(source->status());
  std::string content;
  source->Read(length, content);
  ABSL_RETURN_IF_ERROR(source->status());
  ABSL_ASSIGN_OR_RETURN(bool is_deflated,
                        IsFileDeflated(source, content_types_file_entry));
  if (is_deflated) {
    ABSL_ASSIGN_OR_RETURN(content, Uncompress(content));
  }
  return ContentTypesStream{.content = content, .is_deflated = is_deflated};
}

absl::Status UpdateContentTypesStream(ContentTypesStream& stream,
                                      absl::string_view content_type,
                                      absl::string_view part_name) {
  std::string override_element =
      absl::Substitute(R"(<Override ContentType="$0" PartName="/$1"/>)",
                       content_type, part_name);

  // If the override already exists, we do nothing.
  if (stream.content.find(override_element) != std::string::npos) {
    return absl::OkStatus();
  }

  size_t pos = stream.content.rfind("</Types>");
  if (pos == std::string::npos) {
    return absl::InvalidArgumentError(
        "Invalid content types stream: missing </Types>");
  }
  stream.content.insert(pos, override_element);
  return absl::OkStatus();
}

absl::StatusOr<ContentTypesStreamMetadata> WriteContentTypesStream(
    const ContentTypesStream& stream, bool write_data_descriptor,
    riegeli::Writer* absl_nonnull destination) {
  // Write the updated content types stream to the destination.
  std::string content_types_stream_payload;
  if (stream.is_deflated) {
    ABSL_ASSIGN_OR_RETURN(content_types_stream_payload,
                          Compress(stream.content));
  } else {
    content_types_stream_payload = stream.content;
  }
  destination->Write(content_types_stream_payload);
  ABSL_RETURN_IF_ERROR(destination->status());

  ContentTypesStreamMetadata metadata = {
      .crc32 = ZipFileCrc(stream.content),
      .compressed_size =
          static_cast<uint32_t>(content_types_stream_payload.size()),
      .uncompressed_size = static_cast<uint32_t>(stream.content.size())};

  if (write_data_descriptor) {
    // Data descriptor signature (4 bytes)
    destination->Write(kZipDataDescriptorSignature);
    ABSL_RETURN_IF_ERROR(destination->status());

    // CRC-32 (4 bytes, little-endian)
    riegeli::WriteLittleEndian<uint32_t>(metadata.crc32, *destination);
    ABSL_RETURN_IF_ERROR(destination->status());

    // Compressed size (4 bytes, little-endian)
    riegeli::WriteLittleEndian<uint32_t>(metadata.compressed_size,
                                         *destination);
    ABSL_RETURN_IF_ERROR(destination->status());

    // Uncompressed size (4 bytes, little-endian)
    riegeli::WriteLittleEndian<uint32_t>(metadata.uncompressed_size,
                                         *destination);
    ABSL_RETURN_IF_ERROR(destination->status());
  }

  return metadata;
}

}  // namespace credentio
