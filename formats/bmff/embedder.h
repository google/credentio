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

#ifndef THIRD_PARTY_CREDENTIO_FORMATS_BMFF_EMBEDDER_H_
#define THIRD_PARTY_CREDENTIO_FORMATS_BMFF_EMBEDDER_H_

#include <cstdint>
#include <optional>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "formats/bmff/box_header.h"
#include "formats/byte_range.h"
#include "proto/bmff_based_hash_assertion.pb.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/writer.h"
#include "utils/byte_instruction.h"

namespace credentio {

// Metadata collected from a single pre-template BMFF box-tree inspection pass.
struct BmffInspectionResult {
  std::optional<ByteRange> insertion_point;
  std::vector<BmffBoxHeader> c2pa_boxes;
  std::vector<BmffBoxHeader> offset_boxes;
};

// Embedder for inserting a C2PA manifest store into a BMFF file.
class BmffEmbedder {
 public:
  // Traverses the BMFF box tree once to locate the manifest insertion point and
  // record C2PA UUID boxes and offset-bearing boxes (`stco`, `co64`, `saio`,
  // `iloc`).
  absl::StatusOr<BmffInspectionResult> InspectMetadata(
      riegeli::Reader& source, bool can_replace_manifest) const;

  // Generates the offset-adjustment and stale-C2PA-replacement byte
  // instructions from a prior `InspectMetadata` result without re-traversing
  // the BMFF box tree.
  absl::StatusOr<std::vector<ByteInstruction>> GenerateByteInstructions(
      riegeli::Reader& source, const BmffInspectionResult& inspection_result,
      uint64_t manifest_store_size, const ByteRange& insertion_point) const;

  // Generates the offset-adjustment byte instructions from `inspection_result`
  // and computes the hard binding hash of the post-embedding asset in a single
  // streaming pass.
  absl::StatusOr<std::vector<ByteInstruction>> GenerateByteInstructionsAndHash(
      riegeli::Reader& source, const BmffInspectionResult& inspection_result,
      uint64_t manifest_store_size, const ByteRange& insertion_point,
      BmffBasedHashAssertion& assertion) const;

  // Reads through the source, locating where any atoms needing offset
  // adjustment or replacement are located and returning the corresponding byte
  // instructions.
  absl::StatusOr<std::vector<ByteInstruction>> Inspect(
      riegeli::Reader& source, uint64_t manifest_store_size,
      const ByteRange& insertion_point, bool can_replace_manifest) const;

  // Reads through the source to generate offset-adjustment byte instructions
  // and computes the hard binding hash of the post-embedding asset.
  absl::StatusOr<std::vector<ByteInstruction>> InspectAndHash(
      riegeli::Reader& source, uint64_t manifest_store_size,
      const ByteRange& insertion_point, bool can_replace_manifest,
      BmffBasedHashAssertion& assertion) const;
};

// Appends the byte instructions required to embed `manifest_store` at
// `insertion_point` into `byte_instructions`.
absl::Status GenerateManifestStoreInstructions(
    const ByteRange& insertion_point, absl::string_view manifest_store,
    std::vector<ByteInstruction>& byte_instructions,
    bool client_supplied_hard_binding = false);

// Calculates the size of the C2PA (UUID) box in the BMFF format.
int64_t CalculateC2paSizeBmff(uint64_t manifest_store_size);
// Writes the C2PA manifest store to the output in the BMFF format at the
// current position and returns the offset of the appended box.
//
// NOTE: This shall be called before the first 'mdat' box in the file and
// before any 'moov' box in the file. To accommodate major_brand and
// compatible_brand verification, it shall be called after the 'ftyp' box.
//
// BMFF files with Merkle tree content bindings are not supported.
absl::Status WriteC2paBmff(absl::string_view manifest_store,
                           riegeli::Writer& output);

// Creates a free box in the BMFF format at the current position.
absl::Status CreateFreeBox(uint64_t size, riegeli::Writer& output);

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_FORMATS_BMFF_EMBEDDER_H_
