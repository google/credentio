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

#include "formats/zip/assessor.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "formats/core_media_type_assessor.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/string_reader.h"
#include "riegeli/bytes/string_writer.h"
#include "riegeli/endian/endian_writing.h"
#include "testing/test_readers.h"
#include "utils/format_type.h"
#include "utils/media_type_assessor.h"

namespace credentio {
namespace {

using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::AllOf;
using ::testing::ElementsAre;
using ::testing::Eq;
using ::testing::Field;
using ::testing::HasSubstr;
using ::testing::IsEmpty;
using ::testing::Optional;

constexpr absl::string_view kMimePptx =
    "application/"
    "vnd.openxmlformats-officedocument.presentationml.presentation";
constexpr absl::string_view kMimeDocx =
    "application/"
    "vnd.openxmlformats-officedocument.wordprocessingml.document";
constexpr absl::string_view kMimeXlsx =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

// Reader that serves an initial prefix and then fails on subsequent pulls.
class PrefixThenFailReader : public riegeli::Reader {
 public:
  explicit PrefixThenFailReader(std::string prefix)
      : prefix_(std::move(prefix)) {
    set_buffer(prefix_.data(), prefix_.size());
    move_limit_pos(prefix_.size());
  }

 protected:
  bool PullSlow(size_t min_length, size_t recommended_length) override {
    return Fail(absl::InternalError("Simulated mid-stream I/O failure"));
  }

 private:
  std::string prefix_;
};

struct ZipEntrySpec {
  std::string filename;
  std::string payload;
  bool use_data_descriptor = false;
};

std::string MakeZipArchive(const std::vector<ZipEntrySpec>& entries,
                           absl::string_view archive_comment = "") {
  std::string out;
  riegeli::StringWriter<> writer(&out);
  std::vector<std::pair<uint32_t, const ZipEntrySpec*>> offsets;

  for (const ZipEntrySpec& entry : entries) {
    const uint32_t local_offset = static_cast<uint32_t>(writer.pos());
    offsets.push_back({local_offset, &entry});
    writer.Write(absl::string_view("PK\x03\x04", 4));
    riegeli::WriteLittleEndian<uint16_t>(20, writer);
    riegeli::WriteLittleEndian<uint16_t>(entry.use_data_descriptor ? 0x0008 : 0,
                                         writer);
    riegeli::WriteLittleEndian<uint16_t>(0, writer);
    riegeli::WriteLittleEndian<uint16_t>(0, writer);
    riegeli::WriteLittleEndian<uint16_t>(0, writer);
    riegeli::WriteLittleEndian<uint32_t>(0, writer);
    const uint32_t local_size =
        entry.use_data_descriptor ? 0
                                  : static_cast<uint32_t>(entry.payload.size());
    riegeli::WriteLittleEndian<uint32_t>(local_size, writer);
    riegeli::WriteLittleEndian<uint32_t>(local_size, writer);
    riegeli::WriteLittleEndian<uint16_t>(
        static_cast<uint16_t>(entry.filename.size()), writer);
    riegeli::WriteLittleEndian<uint16_t>(0, writer);
    writer.Write(entry.filename);
    writer.Write(entry.payload);
    if (entry.use_data_descriptor) {
      writer.Write(absl::string_view("PK\x07\x08", 4));
      riegeli::WriteLittleEndian<uint32_t>(0, writer);
      riegeli::WriteLittleEndian<uint32_t>(
          static_cast<uint32_t>(entry.payload.size()), writer);
      riegeli::WriteLittleEndian<uint32_t>(
          static_cast<uint32_t>(entry.payload.size()), writer);
    }
  }

  const uint32_t cd_offset = static_cast<uint32_t>(writer.pos());
  for (const auto& [local_offset, entry] : offsets) {
    writer.Write(absl::string_view("PK\x01\x02", 4));
    riegeli::WriteLittleEndian<uint16_t>(20, writer);
    riegeli::WriteLittleEndian<uint16_t>(20, writer);
    riegeli::WriteLittleEndian<uint16_t>(
        entry->use_data_descriptor ? 0x0008 : 0, writer);
    riegeli::WriteLittleEndian<uint16_t>(0, writer);
    riegeli::WriteLittleEndian<uint16_t>(0, writer);
    riegeli::WriteLittleEndian<uint16_t>(0, writer);
    riegeli::WriteLittleEndian<uint32_t>(0, writer);
    riegeli::WriteLittleEndian<uint32_t>(
        static_cast<uint32_t>(entry->payload.size()), writer);
    riegeli::WriteLittleEndian<uint32_t>(
        static_cast<uint32_t>(entry->payload.size()), writer);
    riegeli::WriteLittleEndian<uint16_t>(
        static_cast<uint16_t>(entry->filename.size()), writer);
    riegeli::WriteLittleEndian<uint16_t>(0, writer);
    riegeli::WriteLittleEndian<uint16_t>(0, writer);
    riegeli::WriteLittleEndian<uint16_t>(0, writer);
    riegeli::WriteLittleEndian<uint16_t>(0, writer);
    riegeli::WriteLittleEndian<uint32_t>(0, writer);
    riegeli::WriteLittleEndian<uint32_t>(local_offset, writer);
    writer.Write(entry->filename);
  }
  const uint32_t cd_size = static_cast<uint32_t>(writer.pos()) - cd_offset;

  writer.Write(absl::string_view("PK\x05\x06", 4));
  riegeli::WriteLittleEndian<uint16_t>(0, writer);
  riegeli::WriteLittleEndian<uint16_t>(0, writer);
  riegeli::WriteLittleEndian<uint16_t>(static_cast<uint16_t>(entries.size()),
                                       writer);
  riegeli::WriteLittleEndian<uint16_t>(static_cast<uint16_t>(entries.size()),
                                       writer);
  riegeli::WriteLittleEndian<uint32_t>(cd_size, writer);
  riegeli::WriteLittleEndian<uint32_t>(cd_offset, writer);
  riegeli::WriteLittleEndian<uint16_t>(
      static_cast<uint16_t>(archive_comment.size()), writer);
  writer.Write(archive_comment);
  writer.Close();
  return out;
}

TEST(IsSupportedTest, FalseForTooFewBytes) {
  std::string zip = "P";
  riegeli::StringReader<> reader(zip);

  EXPECT_FALSE(ZipAssessor().IsSupported(reader));
  EXPECT_EQ(reader.pos(), 0);
}

TEST(IsSupportedTest, FalseOnReaderFailure) {
  FailingReader failing_reader;
  EXPECT_FALSE(ZipAssessor().IsSupported(failing_reader));

  PrefixThenFailReader mid_stream_fail("PK\x03\x04");
  EXPECT_FALSE(ZipAssessor().IsSupported(mid_stream_fail));

  std::string docx = MakeZipArchive({{"word/document.xml", "<w:document/>"}});
  riegeli::StringReader<> closed_reader(docx);
  closed_reader.Close();
  EXPECT_FALSE(ZipAssessor().IsSupported(closed_reader));
}

TEST(IsSupportedTest, FalseForInvalidBeginning) {
  std::string zip = "this_is_not_a_zip";
  riegeli::StringReader<> reader(zip);

  EXPECT_FALSE(ZipAssessor().IsSupported(reader));
  EXPECT_EQ(reader.pos(), 0);
}

TEST(IsSupportedTest, RejectsNonOoxmlZip) {
  std::string zip = MakeZipArchive({{"README.txt", "hello"}});
  riegeli::StringReader<> reader(zip);

  EXPECT_FALSE(ZipAssessor().IsSupported(reader));
  EXPECT_EQ(reader.pos(), 0);
}

TEST(IsSupportedTest, SupportsOoxmlSubtypesWithoutConsumingReader) {
  {
    std::string pptx =
        MakeZipArchive({{"[Content_Types].xml", "<Types/>"},
                        {"_rels/.rels", "<Relationships/>"},
                        {"ppt/presentation.xml", "<p:presentation/>"}});
    riegeli::StringReader<> reader(pptx);
    EXPECT_TRUE(ZipAssessor().IsSupported(reader));
    EXPECT_EQ(reader.pos(), 0);
  }
  {
    std::string docx = MakeZipArchive({{"[Content_Types].xml", "<Types/>"},
                                       {"word/document.xml", "<w:document/>"}});
    riegeli::StringReader<> reader(docx);
    EXPECT_TRUE(ZipAssessor().IsSupported(reader));
    EXPECT_EQ(reader.pos(), 0);
  }
  {
    std::string xlsx = MakeZipArchive(
        {{"[Content_Types].xml", "<Types/>"}, {"xl/workbook.xml", "<wb/>"}});
    riegeli::StringReader<> reader(xlsx);
    EXPECT_TRUE(ZipAssessor().IsSupported(reader));
    EXPECT_EQ(reader.pos(), 0);
  }
}

TEST(IsSupportedTest, FallsBackToCentralDirectoryAndRestoresOffset) {
  {
    std::string large_preamble_docx =
        MakeZipArchive({{"[Content_Types].xml", std::string(6000, 'x')},
                        {"word/document.xml", "<w:document/>"}});
    std::string prefixed = absl::StrCat("\xab\xcd", large_preamble_docx);
    riegeli::StringReader<> reader(prefixed);

    EXPECT_FALSE(ZipAssessor().IsSupported(reader));
    EXPECT_EQ(reader.pos(), 0);

    ASSERT_TRUE(reader.Seek(2));
    EXPECT_TRUE(ZipAssessor().IsSupported(reader));
    EXPECT_EQ(reader.pos(), 2);
  }
  {
    std::string streaming_pptx = MakeZipArchive(
        {{"[Content_Types].xml", "<Types/>", /*use_data_descriptor=*/true},
         {"ppt/presentation.xml", "<p:presentation/>",
          /*use_data_descriptor=*/true}});
    riegeli::StringReader<> reader(streaming_pptx);
    EXPECT_TRUE(ZipAssessor().IsSupported(reader));
    EXPECT_EQ(reader.pos(), 0);
  }
}

TEST(GetFormatTypeTest, ReturnsZip) {
  EXPECT_EQ(ZipAssessor().GetFormatType(), FormatType::kZip);
}

TEST(GetExtensionRegistryTest, RegistersOoxmlExtensions) {
  EXPECT_THAT(
      ZipAssessor().GetExtensionRegistry(),
      ElementsAre(
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      "pptx"),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      kMimePptx),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty())),
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      "docx"),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      kMimeDocx),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty())),
          AllOf(Field(&MediaTypeProcessor::ExtensionRegistryEntry::extension,
                      "xlsx"),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          default_media_type,
                      kMimeXlsx),
                Field(&MediaTypeProcessor::ExtensionRegistryEntry::
                          alternative_media_types,
                      IsEmpty()))));
}

TEST(DetermineMediaTypeTest, DisambiguatesOoxmlLocalHeadersWithoutConsuming) {
  {
    std::string pptx =
        MakeZipArchive({{"[Content_Types].xml", "<Types/>"},
                        {"_rels/.rels", "<Relationships/>"},
                        {"ppt/presentation.xml", "<p:presentation/>"}});
    riegeli::StringReader<> reader(pptx);
    EXPECT_THAT(ZipAssessor().DetermineMediaType(reader),
                Optional(Eq(kMimePptx)));
    EXPECT_EQ(reader.pos(), 0);
  }
  {
    std::string docx = MakeZipArchive({{"[Content_Types].xml", "<Types/>"},
                                       {"word/document.xml", "<w:document/>"}});
    riegeli::StringReader<> reader(docx);
    EXPECT_THAT(ZipAssessor().DetermineMediaType(reader),
                Optional(Eq(kMimeDocx)));
    EXPECT_EQ(reader.pos(), 0);
  }
  {
    std::string xlsx = MakeZipArchive(
        {{"[Content_Types].xml", "<Types/>"}, {"xl/workbook.xml", "<wb/>"}});
    riegeli::StringReader<> reader(xlsx);
    EXPECT_THAT(ZipAssessor().DetermineMediaType(reader),
                Optional(Eq(kMimeXlsx)));
    EXPECT_EQ(reader.pos(), 0);
  }
}

TEST(DetermineMediaTypeTest,
     DisambiguatesViaCentralDirectoryFallbackAndRestoresOffset) {
  {
    // Large preamble pushes OOXML entry past the 4 KiB local header scan
    // window; EOCD also includes a ZIP archive comment.
    std::string large_preamble_docx =
        MakeZipArchive({{"[Content_Types].xml", std::string(6000, 'x')},
                        {"word/document.xml", "<w:document/>"}},
                       /*archive_comment=*/"OOXML archive comment");
    std::string prefixed = absl::StrCat("ab", large_preamble_docx);
    riegeli::StringReader<> reader(prefixed);

    EXPECT_EQ(ZipAssessor().DetermineMediaType(reader), std::nullopt);
    EXPECT_EQ(reader.pos(), 0);

    ASSERT_TRUE(reader.Seek(2));
    EXPECT_THAT(ZipAssessor().DetermineMediaType(reader),
                Optional(Eq(kMimeDocx)));
    EXPECT_EQ(reader.pos(), 2);
  }
  {
    // Data descriptor flag stops local scan, falling back to Central Directory.
    std::string data_desc_pptx = MakeZipArchive(
        {{"[Content_Types].xml", "<Types/>", /*use_data_descriptor=*/true},
         {"ppt/presentation.xml", "<p:presentation/>",
          /*use_data_descriptor=*/true}});
    riegeli::StringReader<> reader(data_desc_pptx);
    EXPECT_THAT(ZipAssessor().DetermineMediaType(reader),
                Optional(Eq(kMimePptx)));
    EXPECT_EQ(reader.pos(), 0);
  }
  {
    // More than 32 non-OOXML local headers precede `xl/workbook.xml`.
    std::vector<ZipEntrySpec> entries;
    entries.reserve(36);
    for (int i = 0; i < 35; ++i) {
      entries.push_back({absl::StrCat("meta/f", i, ".xml"), "<m/>"});
    }
    entries.push_back({"xl/workbook.xml", "<wb/>"});
    std::string many_headers_xlsx = MakeZipArchive(entries);
    riegeli::StringReader<> reader(many_headers_xlsx);
    EXPECT_THAT(ZipAssessor().DetermineMediaType(reader),
                Optional(Eq(kMimeXlsx)));
    EXPECT_EQ(reader.pos(), 0);
  }
}

TEST(DetermineMediaTypeTest, NonSeekableFragmentedStream) {
  {
    std::string pptx =
        MakeZipArchive({{"[Content_Types].xml", "<Types/>"},
                        {"ppt/presentation.xml", "<p:presentation/>"}});
    StreamingFragmentedReader reader(pptx);
    EXPECT_THAT(ZipAssessor().DetermineMediaType(reader),
                Optional(Eq(kMimePptx)));
    EXPECT_EQ(reader.pos(), 0);
  }
  {
    std::string docx = MakeZipArchive({{"[Content_Types].xml", "<Types/>"},
                                       {"word/document.xml", "<w:document/>"}});
    StreamingFragmentedReader reader(docx);
    EXPECT_THAT(ZipAssessor().DetermineMediaType(reader),
                Optional(Eq(kMimeDocx)));
    EXPECT_EQ(reader.pos(), 0);
  }
  {
    std::string xlsx = MakeZipArchive(
        {{"[Content_Types].xml", "<Types/>"}, {"xl/workbook.xml", "<wb/>"}});
    StreamingFragmentedReader reader(xlsx);
    EXPECT_THAT(ZipAssessor().DetermineMediaType(reader),
                Optional(Eq(kMimeXlsx)));
    EXPECT_EQ(reader.pos(), 0);
  }
  {
    // When OOXML entry lies beyond 4 KiB and reader does not support random
    // access or size, Central Directory fallback is skipped cleanly.
    std::string large_preamble_docx =
        MakeZipArchive({{"[Content_Types].xml", std::string(6000, 'x')},
                        {"word/document.xml", "<w:document/>"}});
    StreamingFragmentedReader reader(large_preamble_docx);
    EXPECT_EQ(ZipAssessor().DetermineMediaType(reader), std::nullopt);
    EXPECT_EQ(reader.pos(), 0);
  }
  {
    // Data descriptor flag on first entry prevents local scanning without
    // Central Directory access.
    std::string data_desc_pptx = MakeZipArchive(
        {{"[Content_Types].xml", "<Types/>", /*use_data_descriptor=*/true},
         {"ppt/presentation.xml", "<p:presentation/>",
          /*use_data_descriptor=*/true}});
    StreamingFragmentedReader reader(data_desc_pptx);
    EXPECT_EQ(ZipAssessor().DetermineMediaType(reader), std::nullopt);
    EXPECT_EQ(reader.pos(), 0);
  }
}

TEST(DetermineMediaTypeTest, RejectsNonOoxmlEmptyTruncatedAndInvalidZipInputs) {
  {
    std::string generic_zip = MakeZipArchive({{"README.txt", "hello"}});
    riegeli::StringReader<> reader(generic_zip);
    EXPECT_EQ(ZipAssessor().DetermineMediaType(reader), std::nullopt);
    EXPECT_EQ(reader.pos(), 0);
  }
  {
    // Empty ZIP archive starts directly with EOCD `PK\x05\x06`, not
    // `PK\x03\x04`.
    std::string empty_zip = MakeZipArchive({});
    riegeli::StringReader<> reader(empty_zip);
    EXPECT_EQ(ZipAssessor().DetermineMediaType(reader), std::nullopt);
    EXPECT_EQ(reader.pos(), 0);
  }
  {
    riegeli::StringReader<> truncated(absl::string_view("PK\x03", 3));
    EXPECT_EQ(ZipAssessor().DetermineMediaType(truncated), std::nullopt);
    EXPECT_EQ(truncated.pos(), 0);
  }
  {
    riegeli::StringReader<> not_zip("not_a_zip_header");
    EXPECT_EQ(ZipAssessor().DetermineMediaType(not_zip), std::nullopt);
    EXPECT_EQ(not_zip.pos(), 0);
  }
}

TEST(CoreMediaTypeAssessorTest, ResolvesOoxmlExtensionsAssetsAndFormats) {
  std::unique_ptr<MediaTypeAssessor> assessor = CreateCoreMediaTypeAssessor();
  ASSERT_NE(assessor, nullptr);

  EXPECT_THAT(assessor->DetermineMediaType("deck.pptx"),
              Optional(Eq(kMimePptx)));
  EXPECT_THAT(assessor->DetermineMediaType("REPORT.DOCX"),
              Optional(Eq(kMimeDocx)));
  EXPECT_THAT(assessor->DetermineMediaType("sheet.xlsx"),
              Optional(Eq(kMimeXlsx)));

  EXPECT_EQ(assessor->DetermineFormatType(kMimePptx), FormatType::kZip);
  EXPECT_EQ(assessor->DetermineFormatType(kMimeDocx), FormatType::kZip);
  EXPECT_EQ(assessor->DetermineFormatType(kMimeXlsx), FormatType::kZip);

  std::string pptx =
      MakeZipArchive({{"[Content_Types].xml", "<Types/>"},
                      {"ppt/presentation.xml", "<p:presentation/>"}});
  riegeli::StringReader<> pptx_reader(pptx);
  EXPECT_THAT(assessor->DetermineMediaType(pptx_reader),
              IsOkAndHolds(Optional(Eq(kMimePptx))));
  EXPECT_EQ(pptx_reader.pos(), 0);

  std::string docx = MakeZipArchive(
      {{"[Content_Types].xml", "<Types/>"}, {"word/document.xml", "<d/>"}});
  riegeli::StringReader<> docx_reader(docx);
  EXPECT_THAT(assessor->DetermineMediaType(docx_reader),
              IsOkAndHolds(Optional(Eq(kMimeDocx))));
  EXPECT_EQ(docx_reader.pos(), 0);

  std::string xlsx = MakeZipArchive(
      {{"[Content_Types].xml", "<Types/>"}, {"xl/workbook.xml", "<wb/>"}});
  riegeli::StringReader<> xlsx_reader(xlsx);
  EXPECT_THAT(assessor->DetermineMediaType(xlsx_reader),
              IsOkAndHolds(Optional(Eq(kMimeXlsx))));
  EXPECT_EQ(xlsx_reader.pos(), 0);

  FailingReader failing_reader;
  EXPECT_THAT(
      assessor->DetermineMediaType(failing_reader),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("Simulated I/O")));

  PrefixThenFailReader mid_stream_fail("PK\x03\x04");
  EXPECT_THAT(assessor->DetermineMediaType(mid_stream_fail),
              StatusIs(absl::StatusCode::kInternal,
                       HasSubstr("Simulated mid-stream I/O")));

  riegeli::StringReader<> closed_reader(docx);
  closed_reader.Close();
  EXPECT_THAT(assessor->DetermineMediaType(closed_reader),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

}  // namespace
}  // namespace credentio
