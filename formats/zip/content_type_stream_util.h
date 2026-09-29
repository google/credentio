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

#ifndef THIRD_PARTY_CREDENTIO_FORMATS_ZIP_CONTENT_TYPE_STREAM_UTIL_H_
#define THIRD_PARTY_CREDENTIO_FORMATS_ZIP_CONTENT_TYPE_STREAM_UTIL_H_

#include <cstdint>
#include <string>

#include "absl/base/nullability.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "formats/zip/reader.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/writer.h"

namespace credentio {

// The content types stream, including its original content and whether it was
// deflated.
struct ContentTypesStream {
  std::string content;
  bool is_deflated;
};

// Metadata for a ContentTypesStream written to a ZIP archive.
struct ContentTypesStreamMetadata {
  uint32_t crc32;
  uint32_t compressed_size;
  uint32_t uncompressed_size;
};

// Reads the content types stream from the source, and inflates it if necessary.
absl::StatusOr<ContentTypesStream> ReadContentTypesStream(
    riegeli::Reader* absl_nonnull source,
    const ZipReader::FileEntry& content_types_file_entry);

// Updates the given ContentTypesStream in place by inserting an <Override>
// element for the given content_type and part_name before the closing </Types>
// tag.
absl::Status UpdateContentTypesStream(ContentTypesStream& stream,
                                      absl::string_view content_type,
                                      absl::string_view part_name);

// Writes the given content types stream payload to the destination, along with
// the data descriptor signature, CRC32, compressed size, and uncompressed size
// if write_data_descriptor is true. Returns the metadata of the stream.
absl::StatusOr<ContentTypesStreamMetadata> WriteContentTypesStream(
    const ContentTypesStream& stream, bool write_data_descriptor,
    riegeli::Writer* absl_nonnull destination);

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_FORMATS_ZIP_CONTENT_TYPE_STREAM_UTIL_H_
