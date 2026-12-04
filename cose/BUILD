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
    name = "validation_status_util",
    hdrs = ["validation_status_util.h"],
    deps = [
        "//constants:status_codes",
        "//proto:validation_status_cc_proto",
        "@abseil-cpp//absl/strings",
    ],
)

cc_library(
    name = "sig_structure",
    srcs = ["sig_structure.cc"],
    hdrs = ["sig_structure.h"],
    deps = [
        "//cbor",
        "//cbor:parse",
        "//crypto:algorithms",
        "@abseil-cpp//absl/log",
        "@abseil-cpp//absl/log:absl_log",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:string_view",
        "@libcppbor",
    ],
)

cc_test(
    name = "sig_structure_test",
    srcs = ["sig_structure_test.cc"],
    deps = [
        ":sig_structure",
        "//cbor",
        "//cbor:parse",
        "//crypto:algorithms",
        "//testing:cbor_utils",
        "@abseil-cpp//absl/log:check",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:status_matchers",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@googletest//:gtest_main",
    ],
)

cc_library(
    name = "ocsp_verifier",
    srcs = ["ocsp_verifier.cc"],
    hdrs = ["ocsp_verifier.h"],
    deps = [
        ":validation_status_util",
        "//constants:labels",
        "//constants:status_codes",
        "//crypto:crypto_read_handler",
        "//proto:validation_status_cc_proto",
        "@abseil-cpp//absl/base:nullability",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/time",
        "@abseil-cpp//absl/types:span",
    ],
)

cc_test(
    name = "ocsp_verifier_test",
    srcs = ["ocsp_verifier_test.cc"],
    deps = [
        ":ocsp_verifier",
        "//constants:status_codes",
        "//crypto/default:pem",
        "//proto:validation_status_cc_proto",
        "//testing:pem",
        "//tsp:verified_timestamp",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_matchers",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/time",
        "@abseil-cpp//absl/types:span",
        "@boringssl//:crypto",
        "@googletest//:gtest_main",
    ],
)

cc_library(
    name = "cose_sign1",
    srcs = ["cose_sign1.cc"],
    hdrs = ["cose_sign1.h"],
    deps = [
        ":ocsp_verifier",
        ":sig_structure",
        ":validation_status_util",
        "//constants:labels",
        "//constants:spec_version",
        "//constants:status_codes",
        "//crypto:algorithms",
        "//crypto:crypto_read_handler",
        "//crypto:hash",
        "//proto:assurance_level_cc_proto",
        "//proto:signature_info_cc_proto",
        "//proto:validation_status_cc_proto",
        "//tsp:timestamp_parsing",
        "//tsp:verified_timestamp",
        "@abseil-cpp//absl/base:nullability",
        "@abseil-cpp//absl/log",
        "@abseil-cpp//absl/log:absl_log",
        "@abseil-cpp//absl/log:check",
        "@abseil-cpp//absl/memory",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:string_view",
        "@abseil-cpp//absl/time",
        "@abseil-cpp//absl/time:clock_interface",
        "@abseil-cpp//absl/types:span",
        "@boringssl//:crypto",
        "@protobuf//:timestamp_cc_proto",
    ],
)

cc_library(
    name = "verifier",
    srcs = ["verifier.cc"],
    hdrs = ["verifier.h"],
    deps = [
        ":cose_sign1",
        ":sig_structure",
        ":validation_status_util",
        "//constants:labels",
        "//constants:spec_version",
        "//constants:status_codes",
        "//crypto:crypto_read_handler",
        "//crypto:hash",
        "//crypto/default:hasher",
        "//proto:cose_verification_result_cc_proto",
        "//proto:signature_info_cc_proto",
        "//proto:validation_status_cc_proto",
        "@abseil-cpp//absl/base:nullability",
        "@abseil-cpp//absl/log",
        "@abseil-cpp//absl/log:check",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/time:clock_interface",
        "@protobuf//:timestamp_cc_proto",
    ],
)

cc_test(
    name = "verifier_test",
    srcs = ["verifier_test.cc"],
    data = ["//testing/testdata/keys"],
    deps = [
        ":sig_structure",
        ":verifier",
        "//constants:spec_version",
        "//constants:status_codes",
        "//crypto:algorithms",
        "//crypto:crypto_read_handler",
        "//crypto/default:default_crypto_read_handler",
        "//proto:signature_info_cc_proto",
        "//testing:cbor_utils",
        "//testing:crypto_testing",
        "//testing:proto_test_utils",
        "//testing:test_file_utils",
        "//testing:test_validation_tracker",
        "@abseil-cpp//absl/log:absl_check",
        "@abseil-cpp//absl/status:status_matchers",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:string_view",
        "@abseil-cpp//absl/time",
        "@abseil-cpp//absl/time:simulated_clock",
        "@boringssl//:crypto",
        "@googletest//:gtest_main",
        "@libcppbor",
    ],
)

cc_library(
    name = "simple_cms_parser",
    srcs = ["simple_cms_parser.cc"],
    hdrs = ["simple_cms_parser.h"],
    deps = [
        "//crypto:algorithms",
        "//crypto/default/cms:certificates",
        "//crypto/default/cms:cms_parser",
        "//crypto/default/cms:verify_signature",
        "//tsp:cms_parser",
        "//tsp:constants",
        "//tsp:parsed_timestamp_token",
        "@abseil-cpp//absl/algorithm:container",
        "@abseil-cpp//absl/memory",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:str_format",
        "@abseil-cpp//absl/strings:string_view",
        "@boringssl//:crypto",
    ],
)

cc_test(
    name = "simple_cms_parser_test",
    srcs = ["simple_cms_parser_test.cc"],
    deps = [
        ":simple_cms_parser",
        "//crypto:algorithms",
        "//tsp:parsed_timestamp_token",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_matchers",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/strings:string_view",
        "@googletest//:gtest_main",
    ],
)

cc_library(
    name = "timestamp_creator",
    srcs = ["timestamp_creator.cc"],
    hdrs = ["timestamp_creator.h"],
    deps = [
        ":sig_structure",
        "//async:async_context",
        "//crypto:hash",
        "//crypto:timestamp_write_handler",
        "@abseil-cpp//absl/base:nullability",
        "@abseil-cpp//absl/functional:any_invocable",
        "@abseil-cpp//absl/log:die_if_null",
        "@abseil-cpp//absl/status:status_macros",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
        "@libcppbor",
    ],
)

cc_test(
    name = "timestamp_creator_test",
    srcs = ["timestamp_creator_test.cc"],
    deps = [
        ":sig_structure",
        ":simple_cms_parser",
        ":timestamp_creator",
        "//crypto:timestamp_write_handler",
        "//crypto/default:hasher",
        "//testing:create_test_crypto_write_handler",
        "//testing:local_key_crypto_write_handler",
        "//tsp:parsed_timestamp_token",
        "//tsp:timestamp_verifier",
        "//tsp:verified_timestamp",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_matchers",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
        "@abseil-cpp//absl/time",
        "@abseil-cpp//absl/time:clock_interface",
        "@abseil-cpp//absl/time:simulated_clock",
        "@googletest//:gtest_main",
    ],
)

cc_library(
    name = "timestamp_updater",
    srcs = ["timestamp_updater.cc"],
    hdrs = ["timestamp_updater.h"],
    deps = [
        ":sig_structure",
        ":timestamp_creator",
        "//async:async_context",
        "@abseil-cpp//absl/base:nullability",
        "@abseil-cpp//absl/functional:any_invocable",
        "@abseil-cpp//absl/log:die_if_null",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
        "@libcppbor",
    ],
)

cc_test(
    name = "timestamp_updater_test",
    srcs = ["timestamp_updater_test.cc"],
    deps = [
        ":sig_structure",
        ":simple_cms_parser",
        ":timestamp_creator",
        ":timestamp_updater",
        "//async:async_context",
        "//crypto:timestamp_write_handler",
        "//crypto/default:hasher",
        "//testing:create_test_crypto_write_handler",
        "//tsp:parsed_timestamp_token",
        "//tsp:timestamp_verifier",
        "//tsp:verified_timestamp",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:status_matchers",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
        "@abseil-cpp//absl/synchronization",
        "@abseil-cpp//absl/time",
        "@abseil-cpp//absl/time:clock_interface",
        "@abseil-cpp//absl/time:simulated_clock",
        "@googletest//:gtest_main",
    ],
)
