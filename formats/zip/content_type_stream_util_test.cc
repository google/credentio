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
#include <string>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/string_view.h"
#include "formats/zip/constants.h"
#include "formats/zip/reader.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "riegeli/bytes/string_reader.h"
#include "riegeli/bytes/string_writer.h"

namespace credentio {
namespace {

using ::absl_testing::StatusIs;
using ::testing::HasSubstr;

TEST(ContentTypeStreamUtilTest, UpdateContentTypesStreamAddsNewOverride) {
  ContentTypesStream stream = {
      .content = R"(<?xml version="1.0"?><Types></Types>)",
      .is_deflated = false};
  ABSL_ASSERT_OK(UpdateContentTypesStream(stream, kZipC2paManifestMimeType,
                                          kZipManifestFileName));

  EXPECT_THAT(
      stream.content,
      HasSubstr(
          R"(<Override ContentType="application/c2pa" PartName="/META-INF/content_credential.c2pa"/>)"));
}

TEST(ContentTypeStreamUtilTest, UpdateContentTypesStreamSkipsExistingOverride) {
  ContentTypesStream stream = {
      .content =
          R"(<?xml version="1.0"?><Types><Override ContentType="application/c2pa" PartName="/META-INF/content_credential.c2pa"/></Types>)",
      .is_deflated = false};
  ABSL_ASSERT_OK(UpdateContentTypesStream(stream, kZipC2paManifestMimeType,
                                          kZipManifestFileName));

  EXPECT_EQ(
      stream.content,
      R"(<?xml version="1.0"?><Types><Override ContentType="application/c2pa" PartName="/META-INF/content_credential.c2pa"/></Types>)");
}

TEST(ContentTypeStreamUtilTest,
     UpdateContentTypesStreamFailsWithoutClosingTag) {
  ContentTypesStream stream = {
      .content = R"(<?xml version="1.0"?><Types>Some random data)",
      .is_deflated = false};

  EXPECT_THAT(UpdateContentTypesStream(stream, kZipC2paManifestMimeType,
                                       kZipManifestFileName),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("missing </Types>")));
}

TEST(ContentTypeStreamUtilTest, WriteContentTypesStreamSucceeds) {
  ContentTypesStream stream = {
      .content = R"(<?xml version="1.0"?><Types></Types>)",
      .is_deflated = false};

  std::string output;
  riegeli::StringWriter destination(&output);

  auto metadata = WriteContentTypesStream(
      stream, /*write_data_descriptor=*/true, &destination);
  ABSL_ASSERT_OK(metadata);
  ASSERT_TRUE(destination.Close());

  // Expected written content size: stream size + 4 (signature) + 4 (crc32) + 4
  // (compressed_size) + 4 (uncompressed_size)
  size_t expected_size = stream.content.size() + 16;
  EXPECT_EQ(output.size(), expected_size);
  EXPECT_EQ(metadata->uncompressed_size, stream.content.size());
  EXPECT_EQ(metadata->compressed_size, stream.content.size());
}

TEST(ContentTypeStreamUtilTest, WriteContentTypesStreamWithDeflateSucceeds) {
  ContentTypesStream stream = {
      .content = R"(<?xml version="1.0"?><Types></Types>)",
      .is_deflated = true};

  std::string output;
  riegeli::StringWriter destination(&output);

  auto metadata = WriteContentTypesStream(
      stream, /*write_data_descriptor=*/true, &destination);
  ABSL_ASSERT_OK(metadata);
  ASSERT_TRUE(destination.Close());

  // Cannot determine exact length because deflate output size varies, but
  // it should be > 16.
  EXPECT_GT(output.size(), 16);
  EXPECT_EQ(metadata->uncompressed_size, stream.content.size());
}

TEST(ContentTypeStreamUtilTest,
     WriteContentTypesStreamWithoutDataDescriptorSucceeds) {
  ContentTypesStream stream = {
      .content = R"(<?xml version="1.0"?><Types></Types>)",
      .is_deflated = false};

  std::string output;
  riegeli::StringWriter destination(&output);

  auto metadata = WriteContentTypesStream(
      stream, /*write_data_descriptor=*/false, &destination);
  ABSL_ASSERT_OK(metadata);
  ASSERT_TRUE(destination.Close());

  // Expected written content size: stream size only
  EXPECT_EQ(output.size(), stream.content.size());
  EXPECT_EQ(metadata->uncompressed_size, stream.content.size());
  EXPECT_EQ(metadata->compressed_size, stream.content.size());
}

TEST(ContentTypeStreamUtilTest, ReadContentTypesStreamLengthErrorWithMaxLimit) {
  std::string input_data = "some data";
  riegeli::StringReader<> reader(input_data);
  ZipReader::FileEntry entry = {
      .file_name = "[Content_Types].xml",
      .file_range = {.offset = 0, .length = 0x7FFFFFFF},
  };
  auto result = ReadContentTypesStream(&reader, entry);
  EXPECT_THAT(
      result.status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("Content types stream size exceeds maximum limit")));
}

}  // namespace
}  // namespace credentio
