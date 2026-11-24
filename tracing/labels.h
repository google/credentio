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

#ifndef THIRD_PARTY_CREDENTIO_TRACING_LABELS_H_
#define THIRD_PARTY_CREDENTIO_TRACING_LABELS_H_

#include "absl/strings/string_view.h"

namespace credentio_tracing {

// Tracer Names - Tracers are typically named after the enclosing class.
//
// Example:
//   BmffEncoder
//   LocalClaimSigner

inline constexpr absl::string_view kTracerBmffEncoder = "BmffEncoder";
inline constexpr absl::string_view kTracerBmffWriter = "BmffWriter";
inline constexpr absl::string_view kTracerByteInstruction = "ByteInstruction";
inline constexpr absl::string_view kTracerFixedKeySigner = "FixedKeySigner";
inline constexpr absl::string_view kTracerGifEmbedder = "GifEmbedder";
inline constexpr absl::string_view kTracerGifHasher = "GifHasher";
inline constexpr absl::string_view kTracerGifWriter = "GifWriter";
inline constexpr absl::string_view kTracerJpegHasher = "JpegHasher";
inline constexpr absl::string_view kTracerJpegWriter = "JpegWriter";
inline constexpr absl::string_view kTracerManifestStoreGenerator =
    "ManifestStoreGenerator";
inline constexpr absl::string_view kTracerPngEmbedder = "PngEmbedder";
inline constexpr absl::string_view kTracerPngHasher = "PngHasher";
inline constexpr absl::string_view kTracerPngWriter = "PngWriter";
inline constexpr absl::string_view kTracerTimestampWriteHandler =
    "TimestampWriteHandler";

// Span Names - Since the tracer has a name (which is typically the class name),
// spans should be named after the method called, with an optional submethod
// portion if the span does not measure the entire function call.
//
// Example:
//   Encode
//   Sign::SignSigStructure
inline constexpr absl::string_view kSpanApplyByteInstructions =
    "ApplyByteInstructions";
inline constexpr absl::string_view kSpanCopyAndEmbed = "CopyAndEmbed";
inline constexpr absl::string_view kSpanCreateTimestamp = "CreateTimestamp";
inline constexpr absl::string_view kSpanDigestGif = "DigestGif";
inline constexpr absl::string_view kSpanDigestJpeg = "DigestJpeg";
inline constexpr absl::string_view kSpanDigestPng = "DigestPng";
inline constexpr absl::string_view kSpanEncode = "Encode";
inline constexpr absl::string_view kSpanFinalizeManifestStore =
    "FinalizeManifestStore";
inline constexpr absl::string_view kSpanGenerateManifestStore =
    "GenerateManifestStore";
inline constexpr absl::string_view kSpanGenerateManifestStoreTemplate =
    "GenerateManifestStoreTemplate";
inline constexpr absl::string_view kSpanInspectAndHash = "InspectAndHash";
inline constexpr absl::string_view kSpanSign = "Sign";
inline constexpr absl::string_view kSpanWrite = "Write";
inline constexpr absl::string_view kSpanWriteInternal = "WriteInternal";

// Attribute Keys
inline constexpr absl::string_view kAttrBytesWritten = "bytes_written";
inline constexpr absl::string_view kAttrInputAssetSize = "input_asset_size";
inline constexpr absl::string_view kAttrManifestStoreSize =
    "manifest_store_size";
inline constexpr absl::string_view kAttrOutputAssetSize = "output_asset_size";

}  // namespace credentio_tracing

#endif  // THIRD_PARTY_CREDENTIO_TRACING_LABELS_H_
