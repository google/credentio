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

#include "utils/two_stage_status_tracker.h"

#include <utility>

#include "constants/status_codes.h"
#include "validator/tracker.h"

namespace credentio {

void TwoStageStatusTracker::RecordSuccess(
    SuccessStatusCode code, ValidationTracker::RecordOptions options) {
  stage_1_success_.push_back(std::make_pair(code, SavedRecordOptions(options)));
}

void TwoStageStatusTracker::RecordFailure(
    FailureStatusCode code, ValidationTracker::RecordOptions options) {
  stage_1_failure_.push_back(std::make_pair(code, SavedRecordOptions(options)));
}

void TwoStageStatusTracker::RecordInformational(
    InformationalStatusCode code, ValidationTracker::RecordOptions options) {
  stage_1_informational_.push_back(
      std::make_pair(code, SavedRecordOptions(options)));
}

void TwoStageStatusTracker::WriteStage1() {
  for (const auto& [code, options] : stage_1_success_) {
    hash_tracker_.RecordSuccess(code, options.Get());
  }
  for (const auto& [code, options] : stage_1_failure_) {
    hash_tracker_.RecordFailure(code, options.Get());
  }
  for (const auto& [code, options] : stage_1_informational_) {
    hash_tracker_.RecordInformational(code, options.Get());
  }
  ClearStage1();
}

void TwoStageStatusTracker::WriteStage2() {
  for (const auto& [code, options] : stage_2_success_) {
    hash_tracker_.RecordSuccess(code, options.Get());
  }
  for (const auto& [code, options] : stage_2_failure_) {
    hash_tracker_.RecordFailure(code, options.Get());
  }
  for (const auto& [code, options] : stage_2_informational_) {
    hash_tracker_.RecordInformational(code, options.Get());
  }
  ClearStage2();
}

}  // namespace credentio
