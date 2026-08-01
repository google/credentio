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

#ifndef THIRD_PARTY_CREDENTIO_JUMBF_INTERNAL_PARSE_EMBEDDED_FILE_DESCRIPTION_BOX_H_
#define THIRD_PARTY_CREDENTIO_JUMBF_INTERNAL_PARSE_EMBEDDED_FILE_DESCRIPTION_BOX_H_

#include "absl/status/statusor.h"
#include "jumbf/box.h"
#include "jumbf/internal/intermediate.h"

namespace jumbf_internal {

absl::StatusOr<jumbf::EmbeddedFileDescriptionBox>
ParseEmbeddedFileDescriptionBox(const IntermediateBox& unwrapped_box);

}  // namespace jumbf_internal

#endif  // THIRD_PARTY_CREDENTIO_JUMBF_INTERNAL_PARSE_EMBEDDED_FILE_DESCRIPTION_BOX_H_
