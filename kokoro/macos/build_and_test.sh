#!/bin/bash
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

# Builds and tests Credentio on a Kokoro macOS VM.
set -euo pipefail

export KOKORO_ARTIFACTS_DIR="${KOKORO_ARTIFACTS_DIR:-/tmpfs/src}"
cd "${KOKORO_ARTIFACTS_DIR}/git/staging"

if command -v bazelisk >/dev/null 2>&1; then
  BAZEL=bazelisk
else
  BAZEL=bazel
fi

# A Bazel server left running keeps the VM session open until the Kokoro
# timeout, so always shut it down.
trap '"${BAZEL}" shutdown || true' EXIT

"${BAZEL}" version
"${BAZEL}" build ...
"${BAZEL}" test --test_output=errors ...
