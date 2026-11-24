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

#include "formats/gif/embedder.h"

#include <cstdint>
#include <memory>
#include <optional>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/strings/string_view.h"
#include "async/async_context.h"
#include "formats/gif/block.h"
#include "riegeli/bytes/copy_all.h"
#include "riegeli/bytes/reader.h"
#include "riegeli/bytes/writer.h"
#include "tracing/labels.h"
#include "tracing/scoped_span.h"
#include "tracing/span.h"
#include "tracing/tracer.h"
#include "tracing/tracer_factory.h"

namespace credentio {
namespace {

absl::Status CopyAndEmbedInternal(riegeli::Reader& input,
                                  absl::string_view manifest_store,
                                  int64_t insert_at_offset,
                                  std::optional<int64_t> existing_c2pa_length,
                                  riegeli::Writer& output) {
  if (!input.Copy(insert_at_offset, output)) {
    return input.StatusOrAnnotate(
        absl::InternalError("failed to copy input up to insert point"));
  }
  // Embed the manifest store.
  ABSL_RETURN_IF_ERROR(WriteGifC2paBlock(manifest_store, output));
  input.Skip(existing_c2pa_length.value_or(0));

  return riegeli::CopyAll(input, output);
}

}  // namespace

absl::Status GifEmbedder::CopyAndEmbed(
    riegeli::Reader& input, absl::string_view manifest_store,
    int64_t insert_at_offset, std::optional<int64_t> existing_c2pa_length,
    riegeli::Writer& output, const AsyncContext& context) const {
  std::shared_ptr<credentio_tracing::Tracer> tracer =
      credentio_tracing::GetTracer(credentio_tracing::kTracerGifEmbedder,
                                   context);
  credentio_tracing::ScopedSpan span(
      tracer->StartSpan(credentio_tracing::kSpanCopyAndEmbed));
  uint64_t input_size = input.SupportsSize() ? input.Size().value_or(0) : 0;
  span->SetAttribute(credentio_tracing::kAttrInputAssetSize, input_size);
  uint64_t start_pos = static_cast<uint64_t>(output.pos());

  absl::Status status = CopyAndEmbedInternal(
      input, manifest_store, insert_at_offset, existing_c2pa_length, output);

  uint64_t output_pos = static_cast<uint64_t>(output.pos());
  span->SetAttribute(credentio_tracing::kAttrBytesWritten,
                     output_pos >= start_pos ? output_pos - start_pos : 0);
  span->SetAttribute(credentio_tracing::kAttrOutputAssetSize, output_pos);
  span.SetStatus(status);
  return status;
}

}  // namespace credentio
