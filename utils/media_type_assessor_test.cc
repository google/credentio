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

#include "utils/media_type_assessor.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/match.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/string_reader.h"
#include "utils/format_type.h"

namespace credentio {
namespace {

using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::Optional;

class FakeMediaTypeProcessor : public MediaTypeProcessor {
 public:
  FakeMediaTypeProcessor(FormatType format_type,
                         std::vector<ExtensionRegistryEntry> registry,
                         absl::string_view magic_prefix = "",
                         absl::string_view detected_media_type = "")
      : format_type_(format_type),
        registry_(std::move(registry)),
        magic_prefix_(magic_prefix),
        detected_media_type_(detected_media_type) {}

  FormatType GetFormatType() const override { return format_type_; }

  absl::Span<const ExtensionRegistryEntry> GetExtensionRegistry()
      const override {
    return registry_;
  }

  std::optional<absl::string_view> DetermineMediaType(
      riegeli::Reader& asset) const override {
    if (magic_prefix_.empty()) {
      return std::nullopt;
    }
    if (!asset.Pull(magic_prefix_.size())) {
      return std::nullopt;
    }
    absl::string_view peeked(asset.cursor(), magic_prefix_.size());
    if (absl::StartsWith(peeked, magic_prefix_)) {
      return detected_media_type_;
    }
    return std::nullopt;
  }

 private:
  FormatType format_type_;
  std::vector<ExtensionRegistryEntry> registry_;
  std::string magic_prefix_;
  std::string detected_media_type_;
};

class CountingFakeProcessor : public FakeMediaTypeProcessor {
 public:
  using FakeMediaTypeProcessor::FakeMediaTypeProcessor;

  std::optional<absl::string_view> DetermineMediaType(
      riegeli::Reader& asset) const override {
    ++calls_;
    return FakeMediaTypeProcessor::DetermineMediaType(asset);
  }

  int calls() const { return calls_; }

 private:
  mutable int calls_ = 0;
};

MediaTypeAssessor MakeDefaultTestAssessor() {
  static constexpr absl::string_view kJpegAlternatives[] = {"image/jpg",
                                                            "image/pjpeg"};
  static constexpr absl::string_view kTiffAlternatives[] = {"image/x-tiff"};

  std::vector<std::unique_ptr<MediaTypeProcessor>> processors;
  processors.push_back(std::make_unique<FakeMediaTypeProcessor>(
      FormatType::kJpeg,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{
          {.extension = "jpg",
           .default_media_type = "image/jpeg",
           .alternative_media_types = kJpegAlternatives},
          {.extension = "jpeg", .default_media_type = "image/jpeg"},
      },
      "\xFF\xD8\xFF", "image/jpeg"));

  processors.push_back(std::make_unique<FakeMediaTypeProcessor>(
      FormatType::kPng,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{
          {.extension = "png", .default_media_type = "image/png"},
      },
      "\x89PNG", "image/png"));

  processors.push_back(std::make_unique<FakeMediaTypeProcessor>(
      FormatType::kTiff,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{
          {.extension = "tif",
           .default_media_type = "image/tiff",
           .alternative_media_types = kTiffAlternatives},
          {.extension = "tiff", .default_media_type = "image/tiff"},
          {.extension = "dng", .default_media_type = "image/x-adobe-dng"},
      },
      "II*\x00", "image/tiff"));

  return MediaTypeAssessor(std::move(processors));
}

TEST(DetermineMediaTypeByFilenameTest, EmptyAssessorReturnsNullopt) {
  MediaTypeAssessor assessor({});

  EXPECT_EQ(assessor.DetermineMediaType("photo.jpg"), std::nullopt);
}

TEST(DetermineMediaTypeByFilenameTest, MatchesKnownExtensions) {
  MediaTypeAssessor assessor = MakeDefaultTestAssessor();

  EXPECT_THAT(assessor.DetermineMediaType("photo.jpg"),
              Optional(Eq("image/jpeg")));
  EXPECT_THAT(assessor.DetermineMediaType("photo.jpeg"),
              Optional(Eq("image/jpeg")));
  EXPECT_THAT(assessor.DetermineMediaType("icon.png"),
              Optional(Eq("image/png")));
  EXPECT_THAT(assessor.DetermineMediaType("scan.tif"),
              Optional(Eq("image/tiff")));
  EXPECT_THAT(assessor.DetermineMediaType("scan.tiff"),
              Optional(Eq("image/tiff")));
  EXPECT_THAT(assessor.DetermineMediaType("raw.dng"),
              Optional(Eq("image/x-adobe-dng")));
}

TEST(DetermineMediaTypeByFilenameTest, IsCaseInsensitive) {
  MediaTypeAssessor assessor = MakeDefaultTestAssessor();

  EXPECT_THAT(assessor.DetermineMediaType("PHOTO.JPG"),
              Optional(Eq("image/jpeg")));
  EXPECT_THAT(assessor.DetermineMediaType("Photo.JpEg"),
              Optional(Eq("image/jpeg")));
  EXPECT_THAT(assessor.DetermineMediaType("ICON.PNG"),
              Optional(Eq("image/png")));
}

TEST(DetermineMediaTypeByFilenameTest, HandlesPathsAndMultipleDots) {
  MediaTypeAssessor assessor = MakeDefaultTestAssessor();

  EXPECT_THAT(assessor.DetermineMediaType("/path/to/my.archive.tar.png"),
              Optional(Eq("image/png")));
  EXPECT_THAT(assessor.DetermineMediaType("dir.jpg/file.png"),
              Optional(Eq("image/png")));
  EXPECT_THAT(assessor.DetermineMediaType(".jpg"), Optional(Eq("image/jpeg")));
}

TEST(DetermineMediaTypeByFilenameTest,
     UnknownOrMissingExtensionReturnsNullopt) {
  MediaTypeAssessor assessor = MakeDefaultTestAssessor();

  EXPECT_EQ(assessor.DetermineMediaType(""), std::nullopt);
  EXPECT_EQ(assessor.DetermineMediaType("no_extension"), std::nullopt);
  EXPECT_EQ(assessor.DetermineMediaType("trailing_dot."), std::nullopt);
  EXPECT_EQ(assessor.DetermineMediaType("dir.jpg/no_ext"), std::nullopt);
  EXPECT_EQ(assessor.DetermineMediaType("document.pdf"), std::nullopt);
}

TEST(DetermineMediaTypeByFilenameTest, DuplicateExtensionUsesFirstProcessor) {
  std::vector<std::unique_ptr<MediaTypeProcessor>> processors;
  processors.push_back(std::make_unique<FakeMediaTypeProcessor>(
      FormatType::kBmff,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{
          {.extension = "mp4", .default_media_type = "video/mp4"},
      }));
  processors.push_back(std::make_unique<FakeMediaTypeProcessor>(
      FormatType::kId3,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{
          {.extension = "mp4", .default_media_type = "audio/mp4"},
      }));

  MediaTypeAssessor assessor(std::move(processors));

  EXPECT_THAT(assessor.DetermineMediaType("clip.mp4"),
              Optional(Eq("video/mp4")));
}

TEST(DetermineFormatTypeTest, EmptyAssessorReturnsUnknown) {
  MediaTypeAssessor assessor({});

  EXPECT_EQ(assessor.DetermineFormatType("image/jpeg"), FormatType::kUnknown);
}

TEST(DetermineFormatTypeTest, MapsDefaultAndAlternatives) {
  MediaTypeAssessor assessor = MakeDefaultTestAssessor();

  // Default media types.
  EXPECT_EQ(assessor.DetermineFormatType("image/jpeg"), FormatType::kJpeg);
  EXPECT_EQ(assessor.DetermineFormatType("image/png"), FormatType::kPng);
  EXPECT_EQ(assessor.DetermineFormatType("image/tiff"), FormatType::kTiff);
  EXPECT_EQ(assessor.DetermineFormatType("image/x-adobe-dng"),
            FormatType::kTiff);

  // Alternative media types.
  EXPECT_EQ(assessor.DetermineFormatType("image/jpg"), FormatType::kJpeg);
  EXPECT_EQ(assessor.DetermineFormatType("image/pjpeg"), FormatType::kJpeg);
  EXPECT_EQ(assessor.DetermineFormatType("image/x-tiff"), FormatType::kTiff);
}

TEST(DetermineFormatTypeTest, UnregisteredMediaTypeReturnsUnknown) {
  MediaTypeAssessor assessor = MakeDefaultTestAssessor();

  EXPECT_EQ(assessor.DetermineFormatType(""), FormatType::kUnknown);
  EXPECT_EQ(assessor.DetermineFormatType("IMAGE/JPEG"), FormatType::kUnknown);
  EXPECT_EQ(assessor.DetermineFormatType("application/pdf"),
            FormatType::kUnknown);
}

TEST(DetermineFormatTypeTest, DuplicateMediaTypeUsesFirstProcessor) {
  std::vector<std::unique_ptr<MediaTypeProcessor>> processors;
  processors.push_back(std::make_unique<FakeMediaTypeProcessor>(
      FormatType::kBmff,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{
          {.extension = "heif", .default_media_type = "image/heif"},
      }));
  processors.push_back(std::make_unique<FakeMediaTypeProcessor>(
      FormatType::kTiff,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{
          {.extension = "heif2", .default_media_type = "image/heif"},
      }));

  MediaTypeAssessor assessor(std::move(processors));

  EXPECT_EQ(assessor.DetermineFormatType("image/heif"), FormatType::kBmff);
}

TEST(DetermineMediaTypeFromAssetTest, EmptyAssessorReturnsNullopt) {
  MediaTypeAssessor assessor({});

  riegeli::StringReader<> reader("\xFF\xD8\xFF\xE0");
  EXPECT_THAT(assessor.DetermineMediaType(reader), IsOkAndHolds(std::nullopt));
}

TEST(DetermineMediaTypeFromAssetTest, MatchesRegisteredFormats) {
  MediaTypeAssessor assessor = MakeDefaultTestAssessor();

  riegeli::StringReader<> jpeg_reader("\xFF\xD8\xFF\xE0some_jpeg_bytes");
  EXPECT_THAT(assessor.DetermineMediaType(jpeg_reader),
              IsOkAndHolds(Optional(Eq("image/jpeg"))));
  EXPECT_EQ(jpeg_reader.pos(), 0);

  riegeli::StringReader<> png_reader("\x89PNG\r\n\x1a\nsome_png_bytes");
  EXPECT_THAT(assessor.DetermineMediaType(png_reader),
              IsOkAndHolds(Optional(Eq("image/png"))));
  EXPECT_EQ(png_reader.pos(), 0);
}

TEST(DetermineMediaTypeFromAssetTest, UnrecognizedAssetReturnsNullopt) {
  MediaTypeAssessor assessor = MakeDefaultTestAssessor();

  riegeli::StringReader<> unknown_reader("GIF89a_unregistered_magic");
  EXPECT_THAT(assessor.DetermineMediaType(unknown_reader),
              IsOkAndHolds(std::nullopt));
  EXPECT_EQ(unknown_reader.pos(), 0);
}

TEST(DetermineMediaTypeFromAssetTest, ShortCircuitsOnFirstMatch) {
  auto first = std::make_unique<CountingFakeProcessor>(
      FormatType::kJpeg,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{}, "MAGIC",
      "image/jpeg");
  const CountingFakeProcessor* first_ptr = first.get();

  auto second = std::make_unique<CountingFakeProcessor>(
      FormatType::kPng,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{}, "MAGIC",
      "image/png");
  const CountingFakeProcessor* second_ptr = second.get();

  std::vector<std::unique_ptr<MediaTypeProcessor>> processors;
  processors.push_back(std::move(first));
  processors.push_back(std::move(second));

  MediaTypeAssessor assessor(std::move(processors));

  riegeli::StringReader<> reader("MAGIC_PAYLOAD");
  EXPECT_THAT(assessor.DetermineMediaType(reader),
              IsOkAndHolds(Optional(Eq("image/jpeg"))));
  EXPECT_EQ(first_ptr->calls(), 1);
  EXPECT_EQ(second_ptr->calls(), 0);
}

TEST(DetermineMediaTypeFromAssetTest,
     InvalidReaderReturnsErrorWithoutCallingProcessors) {
  auto processor = std::make_unique<CountingFakeProcessor>(
      FormatType::kJpeg,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{}, "MAGIC",
      "image/jpeg");
  const CountingFakeProcessor* processor_ptr = processor.get();

  std::vector<std::unique_ptr<MediaTypeProcessor>> processors;
  processors.push_back(std::move(processor));
  MediaTypeAssessor assessor(std::move(processors));

  riegeli::StringReader<> closed_reader("MAGIC_PAYLOAD");
  closed_reader.Close();
  EXPECT_THAT(assessor.DetermineMediaType(closed_reader),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_EQ(processor_ptr->calls(), 0);

  riegeli::StringReader<> failed_reader("MAGIC_PAYLOAD");
  failed_reader.Fail(absl::UnavailableError("simulated read failure"));
  EXPECT_THAT(assessor.DetermineMediaType(failed_reader),
              StatusIs(absl::StatusCode::kUnavailable));
  EXPECT_EQ(processor_ptr->calls(), 0);
}

TEST(DetermineMediaTypeFromAssetTest,
     ReaderFailureDuringProcessingPropagatesErrorAndShortCircuits) {
  class FailingFakeProcessor : public FakeMediaTypeProcessor {
   public:
    using FakeMediaTypeProcessor::FakeMediaTypeProcessor;

    std::optional<absl::string_view> DetermineMediaType(
        riegeli::Reader& asset) const override {
      asset.Fail(absl::UnavailableError("simulated mid-stream failure"));
      return std::nullopt;
    }
  };

  auto first = std::make_unique<FailingFakeProcessor>(
      FormatType::kJpeg,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{});
  auto second = std::make_unique<CountingFakeProcessor>(
      FormatType::kPng,
      std::vector<MediaTypeProcessor::ExtensionRegistryEntry>{}, "MAGIC",
      "image/png");
  const CountingFakeProcessor* second_ptr = second.get();

  std::vector<std::unique_ptr<MediaTypeProcessor>> processors;
  processors.push_back(std::move(first));
  processors.push_back(std::move(second));

  MediaTypeAssessor assessor(std::move(processors));

  riegeli::StringReader<> reader("MAGIC_PAYLOAD");
  EXPECT_THAT(assessor.DetermineMediaType(reader),
              StatusIs(absl::StatusCode::kUnavailable));
  EXPECT_EQ(second_ptr->calls(), 0);
}

}  // namespace
}  // namespace credentio
