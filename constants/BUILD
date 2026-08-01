# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

load("@rules_cc//cc:defs.bzl", "cc_library")

package(default_visibility = ["//visibility:public"])

cc_library(
    name = "status_codes",
    hdrs = ["status_codes.h"],
    deps = ["@abseil-cpp//absl/strings"],
)

cc_library(
    name = "labels",
    hdrs = ["labels.h"],
    deps = [
        "//jumbf:constants",
        "//uuid",
        "@abseil-cpp//absl/strings:string_view",
    ],
)

cc_library(
    name = "ingredient_relationships",
    hdrs = ["ingredient_relationships.h"],
    deps = [
        "@abseil-cpp//absl/strings:string_view",
    ],
)

cc_library(
    name = "spec_version",
    hdrs = ["spec_version.h"],
    deps = [
        "@abseil-cpp//absl/strings:string_view",
    ],
)
