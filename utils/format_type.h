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

#ifndef THIRD_PARTY_CREDENTIO_UTILS_FORMAT_TYPE_H_
#define THIRD_PARTY_CREDENTIO_UTILS_FORMAT_TYPE_H_

#include "absl/strings/string_view.h"

namespace credentio {

enum class FormatType {
  kUnknown,
  kBmff,
  kGif,
  kId3,
  kJpeg,
  kPdf,
  kPng,
  kRiff,
  kTiff,
  kZip,
};

constexpr absl::string_view FormatTypeToString(FormatType format_type) {
  switch (format_type) {
    case FormatType::kUnknown:
      return "unknown";
    case FormatType::kBmff:
      return "bmff";
    case FormatType::kGif:
      return "gif";
    case FormatType::kId3:
      return "id3";
    case FormatType::kJpeg:
      return "jpeg";
    case FormatType::kPdf:
      return "pdf";
    case FormatType::kPng:
      return "png";
    case FormatType::kRiff:
      return "riff";
    case FormatType::kTiff:
      return "tiff";
    case FormatType::kZip:
      return "zip";
  }
  return "unknown";
}

template <typename Sink>
void AbslStringify(Sink& sink, FormatType format_type) {
  sink.Append(FormatTypeToString(format_type));
}

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_UTILS_FORMAT_TYPE_H_
