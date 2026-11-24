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

#include "formats/core_media_type_assessor.h"

#include <memory>
#include <utility>
#include <vector>

#include "formats/bmff/assessor.h"
#include "formats/gif/assessor.h"
#include "formats/id3/assessor.h"
#include "formats/jpeg/assessor.h"
#include "formats/pdf/assessor.h"
#include "formats/png/assessor.h"
#include "formats/riff/assessor.h"
#include "formats/tiff/assessor.h"
#include "formats/zip/assessor.h"
#include "utils/media_type_assessor.h"

namespace credentio {

// Creates a MediaTypeAssessor with the full set of supported format types.
std::unique_ptr<MediaTypeAssessor> CreateCoreMediaTypeAssessor() {
  std::vector<std::unique_ptr<MediaTypeProcessor>> processors;
  processors.push_back(std::make_unique<JpegAssessor>());
  processors.push_back(std::make_unique<PngAssessor>());
  processors.push_back(std::make_unique<GifAssessor>());
  processors.push_back(std::make_unique<PdfAssessor>());
  processors.push_back(std::make_unique<RiffAssessor>());
  processors.push_back(std::make_unique<Id3Assessor>());
  processors.push_back(std::make_unique<ZipAssessor>());
  processors.push_back(std::make_unique<TiffAssessor>());
  processors.push_back(std::make_unique<BmffAssessor>());

  return std::make_unique<MediaTypeAssessor>(std::move(processors));
}

}  // namespace credentio
