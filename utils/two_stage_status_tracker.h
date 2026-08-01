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

#ifndef THIRD_PARTY_CREDENTIO_UTILS_TWO_STAGE_STATUS_TRACKER_H_
#define THIRD_PARTY_CREDENTIO_UTILS_TWO_STAGE_STATUS_TRACKER_H_

#include <string>
#include <utility>
#include <vector>

#include "constants/status_codes.h"
#include "proto/manifest.pb.h"
#include "proto/validation_result.pb.h"
#include "proto/validation_status.pb.h"
#include "utils/status_tracker.h"
#include "validator/tracker.h"

namespace credentio {

// A StatusTracker for recording validation status codes and failure codes to
// another StatusTracker.
//
// This implementation is intended to be used when there are outside conditions
// that determine if the status codes should be written to the contained
// StatusTracker.
//
// There are two holding stages for status codes. The three Record* methods will
// store the codes into stage 1. These status codes can either be written to the
// underlying StatusTracker by calling WriteStage1() or they can be moved to
// stage 2 by calling MoveStage1ToStage2().
//
// Once in stage 2, the codes can be written to the underlying StatusTracker by
// calling WriteStage2().
class TwoStageStatusTracker : public StatusTracker {
 public:
  explicit TwoStageStatusTracker(StatusTracker& hash_tracker)
      : hash_tracker_(hash_tracker) {}

  void RecordSuccess(SuccessStatusCode code,
                     ValidationTracker::RecordOptions options) override;

  void RecordFailure(FailureStatusCode code,
                     ValidationTracker::RecordOptions options) override;

  void RecordInformational(InformationalStatusCode code,
                           ValidationTracker::RecordOptions options) override;

  // Writes all the status codes in stage 1 to the underlying StatusTracker.
  // Afterwards stage 1 will be cleared.
  void WriteStage1();

  // Writes all the status codes in stage 2 to the underlying StatusTracker.
  // Afterwards stage 2 will be cleared.
  void WriteStage2();

  // Clears all the status codes in stage 1.
  void ClearStage1() {
    stage_1_success_.clear();
    stage_1_failure_.clear();
    stage_1_informational_.clear();
  }

  // Clears all the status codes in stage 2.
  void ClearStage2() {
    stage_2_success_.clear();
    stage_2_failure_.clear();
    stage_2_informational_.clear();
  }

  // Moves all the status codes in stage 1 to stage 2. Afterwards stage 1 will
  // be cleared.
  void MoveStage1ToStage2() {
    stage_2_success_.insert(stage_2_success_.end(), stage_1_success_.begin(),
                            stage_1_success_.end());
    stage_2_failure_.insert(stage_2_failure_.end(), stage_1_failure_.begin(),
                            stage_1_failure_.end());
    stage_2_informational_.insert(stage_2_informational_.end(),
                                  stage_1_informational_.begin(),
                                  stage_1_informational_.end());
    ClearStage1();
  }

  bool HasFailuresInStage1() const { return !stage_1_failure_.empty(); }

 private:
  // A saved copy of ValidationTracker::RecordOptions (using std::string members
  // instead of absl::string_view).
  struct SavedRecordOptions {
    explicit SavedRecordOptions(ValidationTracker::RecordOptions options)
        : url(options.url), explanation(options.explanation) {}

    ValidationTracker::RecordOptions Get() const {
      return ValidationTracker::RecordOptions{
          .url = url,
          .explanation = explanation,
      };
    }
    std::string url;
    std::string explanation;
  };
  template <typename T>
  using TrackerRecord = std::pair<T, SavedRecordOptions>;

  StatusTracker& hash_tracker_;

  std::vector<TrackerRecord<SuccessStatusCode>> stage_1_success_;
  std::vector<TrackerRecord<FailureStatusCode>> stage_1_failure_;
  std::vector<TrackerRecord<InformationalStatusCode>> stage_1_informational_;

  std::vector<TrackerRecord<SuccessStatusCode>> stage_2_success_;
  std::vector<TrackerRecord<FailureStatusCode>> stage_2_failure_;
  std::vector<TrackerRecord<InformationalStatusCode>> stage_2_informational_;
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_UTILS_TWO_STAGE_STATUS_TRACKER_H_
