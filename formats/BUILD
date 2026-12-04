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

load("@rules_cc//cc:cc_library.bzl", "cc_library")
load("@rules_cc//cc:cc_test.bzl", "cc_test")

package(default_visibility = ["//visibility:public"])

cc_library(
    name = "byte_range",
    hdrs = ["byte_range.h"],
)

cc_library(
    name = "asset_box",
    hdrs = ["asset_box.h"],
    deps = [
        ":byte_range",
    ],
)

cc_library(
    name = "asset_byte_info",
    hdrs = ["asset_byte_info.h"],
    deps = [
        ":asset_box",
        ":byte_range",
    ],
)

cc_library(
    name = "extractor_result",
    testonly = 1,
    hdrs = ["extractor_result.h"],
    deps = [
        ":asset_byte_info",
    ],
)

cc_library(
    name = "extractor",
    hdrs = ["extractor.h"],
    deps = [
        ":asset_box",
        ":byte_range",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
        "@riegeli//riegeli/bytes:reader",
    ],
)

cc_library(
    name = "assessor",
    hdrs = ["assessor.h"],
    deps = [
        "@abseil-cpp//absl/strings:string_view",
        "@riegeli//riegeli/bytes:reader",
    ],
)

cc_library(
    name = "format",
    hdrs = ["format.h"],
    deps = [
        ":assessor",
        ":extractor",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
    ],
)

cc_test(
    name = "format_test",
    srcs = ["format_test.cc"],
    deps = [
        ":assessor",
        ":asset_box",
        ":byte_range",
        ":extractor",
        ":format",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_matchers",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
        "@googletest//:gtest_main",
        "@riegeli//riegeli/bytes:reader",
    ],
)

cc_library(
    name = "registry",
    srcs = ["registry.cc"],
    hdrs = ["registry.h"],
    deps = [
        ":format",
        "@abseil-cpp//absl/container:flat_hash_map",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:string_view",
        "@riegeli//riegeli/bytes:reader",
    ],
)

cc_test(
    name = "registry_test",
    srcs = ["registry_test.cc"],
    deps = [
        ":assessor",
        ":asset_box",
        ":byte_range",
        ":extractor",
        ":format",
        ":registry",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:status_matchers",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
        "@googletest//:gtest_main",
        "@riegeli//riegeli/bytes:reader",
        "@riegeli//riegeli/bytes:string_reader",
    ],
)

cc_library(
    name = "core_registry",
    srcs = ["core_registry.cc"],
    hdrs = ["core_registry.h"],
    deps = [
        ":format",
        ":registry",
        "//formats/bmff:format",
        "//formats/gif:format",
        "//formats/id3:format",
        "//formats/jpeg:format",
        "//formats/pdf:format",
        "//formats/png:format",
        "//formats/riff:format",
        "//formats/tiff:format",
        "//formats/zip:format",
        "@abseil-cpp//absl/log",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
    ],
)

cc_library(
    name = "core_media_type_assessor",
    srcs = ["core_media_type_assessor.cc"],
    hdrs = ["core_media_type_assessor.h"],
    deps = [
        "//formats/bmff:assessor",
        "//formats/gif:assessor",
        "//formats/id3:assessor",
        "//formats/jpeg:assessor",
        "//formats/pdf:assessor",
        "//formats/png:assessor",
        "//formats/riff:assessor",
        "//formats/tiff:assessor",
        "//formats/zip:assessor",
        "//utils:media_type_assessor",
    ],
)

cc_library(
    name = "hasher_data",
    srcs = ["hasher_data.cc"],
    hdrs = ["hasher_data.h"],
    deps = [
        "//bindings:input_hasher",
        "//crypto:algorithms",
        "//proto:data_hash_assertion_cc_proto",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@riegeli//riegeli/bytes:reader",
    ],
)
