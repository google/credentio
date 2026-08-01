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

#ifndef THIRD_PARTY_CREDENTIO_JUMBF_CONVERT_JSON_H_
#define THIRD_PARTY_CREDENTIO_JUMBF_CONVERT_JSON_H_

#include "jumbf/box.h"
#include "nlohmann/json_fwd.hpp"

namespace jumbf {

void to_json(nlohmann::json& json, const ContentBox& box);
void to_json(nlohmann::json& json, const DescriptionBox& box);
void to_json(nlohmann::json& json, const SuperBox& box);
void to_json(nlohmann::json& json, const UnknownBox& box);
void to_json(nlohmann::json& json, const CborBox& box);
void to_json(nlohmann::json& json, const SerializedSuperbox& box);
void to_json(nlohmann::json& json, const BinaryDataBox& box);
void to_json(nlohmann::json& json, const C2paSaltBox& box);
void to_json(nlohmann::json& json, const JsonBox& box);
void to_json(nlohmann::json& json, const ContentBox& box);

}  // namespace jumbf

#endif  // THIRD_PARTY_CREDENTIO_JUMBF_CONVERT_JSON_H_
