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
    name = "tracker",
    srcs = ["tracker.cc"],
    hdrs = ["tracker.h"],
    deps = [
        "//constants:labels",
        "//constants:status_codes",
        "//proto:manifest_cc_proto",
        "//proto:validation_status_cc_proto",
        "@abseil-cpp//absl/container:flat_hash_set",
        "@abseil-cpp//absl/log:check",
        "@abseil-cpp//absl/strings",
        "@protobuf//:protobuf_lite",
    ],
)

cc_test(
    name = "tracker_test",
    srcs = ["tracker_test.cc"],
    deps = [
        ":tracker",
        "//constants:status_codes",
        "//proto:manifest_cc_proto",
        "//proto:validation_status_cc_proto",
        "//testing:proto_test_utils",
        "@abseil-cpp//absl/strings:string_view",
        "@googletest//:gtest_main",
    ],
)

cc_library(
    name = "validator_metrics",
    hdrs = ["validator_metrics.h"],
    deps = [
        "//proto:manifest_cc_proto",
        "//proto:validation_result_cc_proto",
        "@abseil-cpp//absl/strings",
    ],
)

cc_library(
    name = "result",
    srcs = ["result.cc"],
    hdrs = ["result.h"],
    deps = [
        "//proto:assertion_cc_proto",
        "//proto:manifest_cc_proto",
        "//proto:validation_result_cc_proto",
        "@abseil-cpp//absl/base:nullability",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:string_view",
    ],
)

cc_test(
    name = "result_test",
    srcs = ["result_test.cc"],
    deps = [
        ":result",
        "//proto:assertion_cc_proto",
        "//proto:manifest_cc_proto",
        "//proto:validation_result_cc_proto",
        "//testing:proto_test_utils",
        "@googletest//:gtest_main",
    ],
)

cc_library(
    name = "graph_internals",
    srcs = ["graph_internals.cc"],
    hdrs = ["graph_internals.h"],
    deps = [
        "//proto:assertion_cc_proto",
        "//proto:ingredient_assertion_cc_proto",
        "//proto:validation_status_cc_proto",
        "@abseil-cpp//absl/container:flat_hash_set",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:string_view",
    ],
)

cc_test(
    name = "graph_internals_test",
    srcs = ["graph_internals_test.cc"],
    deps = [
        ":graph_internals",
        "//proto:ingredient_assertion_cc_proto",
        "//proto:validation_status_cc_proto",
        "//testing:proto_test_utils",
        "@abseil-cpp//absl/container:flat_hash_set",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:string_view",
        "@googletest//:gtest_main",
    ],
)

cc_library(
    name = "validation_result_internal",
    srcs = ["validation_result_internal.cc"],
    hdrs = ["validation_result_internal.h"],
    deps = [
        "//proto:manifest_cc_proto",
        "//proto:validation_result_cc_proto",
        "//proto:validation_status_cc_proto",
        "@abseil-cpp//absl/algorithm:container",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
    ],
)

cc_library(
    name = "manifest_consumer",
    hdrs = ["manifest_consumer.h"],
    deps = [
        "//proto:ingredient_validation_result_cc_proto",
        "//proto:manifest_cc_proto",
        "@abseil-cpp//absl/status",
    ],
)

cc_library(
    name = "validator_options",
    hdrs = ["validator_options.h"],
    deps = [
        ":validator_metrics",
        "//constants:spec_version",
        "//crypto:crypto_read_handler",
        "@abseil-cpp//absl/base:nullability",
        "@abseil-cpp//absl/time:clock_interface",
    ],
)

cc_test(
    name = "validation_result_internal_test",
    srcs = ["validation_result_internal_test.cc"],
    deps = [
        ":validation_result_internal",
        "//proto:manifest_cc_proto",
        "//proto:validation_result_cc_proto",
        "//proto:validation_status_cc_proto",
        "//testing:proto_test_utils",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_matchers",
        "@googletest//:gtest_main",
    ],
)

cc_library(
    name = "ingredient_result_converter",
    srcs = ["ingredient_result_converter.cc"],
    hdrs = ["ingredient_result_converter.h"],
    deps = [
        ":ingredient_result",
        ":manifest_consumer",
        ":result",
        "//proto:assertion_cc_proto",
        "//proto:generator_info_cc_proto",
        "//proto:hashed_uri_cc_proto",
        "//proto:ingredient_assertion_cc_proto",
        "//proto:ingredient_validation_result_cc_proto",
        "//proto:manifest_cc_proto",
        "//proto:signature_info_cc_proto",
        "//proto:validation_result_cc_proto",
        "//proto:validation_status_cc_proto",
        "@abseil-cpp//absl/container:flat_hash_map",
        "@abseil-cpp//absl/container:flat_hash_set",
        "@abseil-cpp//absl/hash",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:string_view",
        "@protobuf//:protobuf_lite",
    ],
)

cc_test(
    name = "ingredient_result_converter_test",
    srcs = ["ingredient_result_converter_test.cc"],
    deps = [
        ":ingredient_result",
        ":ingredient_result_converter",
        ":manifest_consumer",
        ":result",
        "//proto:actions_assertion_cc_proto",
        "//proto:assertion_cc_proto",
        "//proto:generator_info_cc_proto",
        "//proto:hashed_uri_cc_proto",
        "//proto:ingredient_assertion_cc_proto",
        "//proto:ingredient_validation_result_cc_proto",
        "//proto:manifest_cc_proto",
        "//proto:signature_info_cc_proto",
        "//proto:validation_result_cc_proto",
        "//proto:validation_status_cc_proto",
        "//testing:proto_test_utils",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_matchers",
        "@googletest//:gtest_main",
    ],
)

cc_library(
    name = "graph",
    srcs = ["graph.cc"],
    hdrs = ["graph.h"],
    deps = [
        ":graph_internals",
        ":tracker",
        ":validator_options",
        "//assertion:hashed_uri_validator",
        "//assertion:validator",
        "//claim:validator",
        "//constants:ingredient_relationships",
        "//constants:labels",
        "//constants:status_codes",
        "//crypto:hash",
        "//jumbf:box",
        "//jumbf:uri",
        "//proto:assertion_cc_proto",
        "//proto:bmff_based_hash_assertion_cc_proto",
        "//proto:boxes_hash_assertion_cc_proto",
        "//proto:collection_data_hash_assertion_cc_proto",
        "//proto:data_hash_assertion_cc_proto",
        "//proto:generator_info_cc_proto",
        "//proto:hashed_uri_cc_proto",
        "//proto:ingredient_assertion_cc_proto",
        "//proto:manifest_cc_proto",
        "//proto:validation_result_cc_proto",
        "//proto:validation_status_cc_proto",
        "//uuid",
        "@abseil-cpp//absl/base:nullability",
        "@abseil-cpp//absl/container:flat_hash_map",
        "@abseil-cpp//absl/container:flat_hash_set",
        "@abseil-cpp//absl/log:check",
        "@abseil-cpp//absl/log:die_if_null",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:string_view",
    ],
)

cc_test(
    name = "graph_test",
    srcs = ["graph_test.cc"],
    deps = [
        ":graph",
        ":tracker",
        ":validator_options",
        "//assertion:validator",
        "//constants:status_codes",
        "//crypto:algorithms",
        "//crypto:hash",
        "//crypto/default:hasher",
        "//jumbf:box",
        "//jumbf:uri",
        "//proto:assertion_cc_proto",
        "//proto:data_hash_assertion_cc_proto",
        "//proto:hashed_uri_cc_proto",
        "//proto:ingredient_assertion_cc_proto",
        "//proto:manifest_cc_proto",
        "//proto:validation_result_cc_proto",
        "//testing:fake_assertion_validator",
        "//testing:fake_claim_validator",
        "//testing:jumbf_utils",
        "//testing:mock_assertion_validator",
        "//testing:proto_test_utils",
        "@abseil-cpp//absl/container:flat_hash_set",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:status_matchers",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/types:span",
        "@googletest//:gtest_main",
    ],
)

cc_library(
    name = "manifest_store_validator",
    hdrs = ["manifest_store_validator.h"],
    deps = [
        "//proto:ingredient_validation_result_cc_proto",
        "//proto:validation_result_cc_proto",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
    ],
)

cc_library(
    name = "manifest_store_validator_impl",
    srcs = ["manifest_store_validator_impl.cc"],
    hdrs = ["manifest_store_validator_impl.h"],
    deps = [
        ":graph",
        ":manifest_store_validator",
        ":result",
        ":validator_metrics",
        ":validator_options",
        "//assertion:validator",
        "//claim:manifest_store_view",
        "//claim:validator",
        "//constants:labels",
        "//constants:spec_version",
        "//constants:status_codes",
        "//cose:verifier",
        "//crypto:hash",
        "//crypto/default:hasher",
        "//jumbf:box",
        "//jumbf:parse",
        "//jumbf:uri",
        "//proto:assertion_cc_proto",
        "//proto:ingredient_assertion_cc_proto",
        "//proto:ingredient_validation_result_cc_proto",
        "//proto:validation_result_cc_proto",
        "//utils:dual_status_tracker",
        "//uuid",
        "@abseil-cpp//absl/base:nullability",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:string_view",
    ],
)

cc_library(
    name = "asset_validator",
    hdrs = ["asset_validator.h"],
    deps = [
        ":result",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
        "@riegeli//riegeli/bytes:reader",
    ],
)

cc_library(
    name = "asset_validator_impl",
    srcs = ["asset_validator_impl.cc"],
    hdrs = ["asset_validator_impl.h"],
    deps = [
        ":asset_validator",
        ":manifest_store_validator",
        ":manifest_store_validator_impl",
        ":result",
        ":validation_result_internal",
        ":validator_metrics",
        ":validator_options",
        "//bindings:validator",
        "//formats:core_registry",
        "//formats:extractor",
        "//formats:format",
        "//formats:registry",
        "//proto:validation_result_cc_proto",
        "@abseil-cpp//absl/base:nullability",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
        "@riegeli//riegeli/bytes:reader",
    ],
)

cc_library(
    name = "ingredient_result",
    hdrs = ["ingredient_result.h"],
    deps = ["//proto:ingredient_validation_result_cc_proto"],
)
