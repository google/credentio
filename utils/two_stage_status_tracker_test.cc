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

#include <string>

#include "absl/strings/str_cat.h"
#include "constants/status_codes.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "proto/assertion.pb.h"
#include "proto/ingredient_assertion.pb.h"
#include "proto/manifest.pb.h"
#include "proto/validation_result.pb.h"
#include "proto/validation_status.pb.h"
#include "testing/proto_test_utils.h"
#include "testing/test_validation_tracker.h"
#include "utils/status_tracker.h"
#include "validator/tracker.h"

namespace credentio {
namespace {

using ::credentio_testing::EqualsProto;
using ::credentio_testing::ParseTextProtoOrDie;
using ::testing::ElementsAre;
using ::testing::IsEmpty;

class RecordingStatusTracker : public StatusTracker {
 public:
  explicit RecordingStatusTracker(ValidationTracker& tracker)
      : tracker_(tracker) {}

  void RecordSuccess(SuccessStatusCode code,
                     ValidationTracker::RecordOptions options) override {
    tracker_.RecordSuccess(code, options);
  }
  void RecordFailure(FailureStatusCode code,
                     ValidationTracker::RecordOptions options) override {
    tracker_.RecordFailure(code, options);
  }
  void RecordInformational(InformationalStatusCode code,
                           ValidationTracker::RecordOptions options) override {
    tracker_.RecordInformational(code, options);
  }

  ValidationTracker& tracker_;
};

TEST(TwoStageStatusTrackerTest, DoesNotWriteOnRecord) {
  TestValidationTracker t;
  RecordingStatusTracker tracker(t.tracker());
  TwoStageStatusTracker pending_tracker(tracker);

  pending_tracker.RecordSuccess(SuccessStatusCode::kAssertionBmffHashMatch, {});
  pending_tracker.RecordFailure(FailureStatusCode::kAssertionBmffHashMismatch,
                                {});
  pending_tracker.RecordInformational(
      InformationalStatusCode::kIngredientUnknownProvenance, {});

  EXPECT_THAT(t.GetSuccesses(), IsEmpty());
  EXPECT_THAT(t.GetFailures(), IsEmpty());
  EXPECT_THAT(t.GetInformationals(), IsEmpty());
}

TEST(TwoStageStatusTrackerTest, WritesStage1OnlyOnce) {
  TestValidationTracker t;
  RecordingStatusTracker tracker(t.tracker());
  TwoStageStatusTracker pending_tracker(tracker);

  pending_tracker.RecordSuccess(SuccessStatusCode::kAssertionBmffHashMatch, {});
  pending_tracker.RecordFailure(FailureStatusCode::kAssertionBmffHashMismatch,
                                {});
  pending_tracker.RecordInformational(
      InformationalStatusCode::kIngredientUnknownProvenance, {});

  pending_tracker.WriteStage1();
  EXPECT_THAT(
      t.GetSuccesses(),
      ElementsAre(absl::StrCat(SuccessStatusCode::kAssertionBmffHashMatch)));
  EXPECT_THAT(
      t.GetFailures(),
      ElementsAre(absl::StrCat(FailureStatusCode::kAssertionBmffHashMismatch)));
  EXPECT_THAT(t.GetInformationals(),
              ElementsAre(absl::StrCat(
                  InformationalStatusCode::kIngredientUnknownProvenance)));

  pending_tracker.WriteStage1();
  EXPECT_THAT(
      t.GetSuccesses(),
      ElementsAre(absl::StrCat(SuccessStatusCode::kAssertionBmffHashMatch)));
  EXPECT_THAT(
      t.GetFailures(),
      ElementsAre(absl::StrCat(FailureStatusCode::kAssertionBmffHashMismatch)));
  EXPECT_THAT(t.GetInformationals(),
              ElementsAre(absl::StrCat(
                  InformationalStatusCode::kIngredientUnknownProvenance)));
}

TEST(TwoStageStatusTrackerTest, ClearsStage1AfterMovingToStage2) {
  TestValidationTracker t;
  RecordingStatusTracker tracker(t.tracker());
  TwoStageStatusTracker pending_tracker(tracker);

  pending_tracker.RecordSuccess(SuccessStatusCode::kAssertionBmffHashMatch, {});
  pending_tracker.RecordFailure(FailureStatusCode::kAssertionBmffHashMismatch,
                                {});
  pending_tracker.RecordInformational(
      InformationalStatusCode::kIngredientUnknownProvenance, {});

  pending_tracker.MoveStage1ToStage2();

  pending_tracker.WriteStage1();

  EXPECT_THAT(t.GetSuccesses(), IsEmpty());
  EXPECT_THAT(t.GetFailures(), IsEmpty());
  EXPECT_THAT(t.GetInformationals(), IsEmpty());
}

TEST(TwoStageStatusTrackerTest,
     CallingMoveStage1ToStage2TwiceDoesNotDuplicateEntries) {
  TestValidationTracker t;
  RecordingStatusTracker tracker(t.tracker());
  TwoStageStatusTracker pending_tracker(tracker);

  pending_tracker.RecordSuccess(SuccessStatusCode::kAssertionBmffHashMatch, {});
  pending_tracker.RecordFailure(FailureStatusCode::kAssertionBmffHashMismatch,
                                {});
  pending_tracker.RecordInformational(
      InformationalStatusCode::kIngredientUnknownProvenance, {});

  pending_tracker.MoveStage1ToStage2();
  pending_tracker.MoveStage1ToStage2();

  pending_tracker.WriteStage2();

  EXPECT_THAT(
      t.GetSuccesses(),
      ElementsAre(absl::StrCat(SuccessStatusCode::kAssertionBmffHashMatch)));
  EXPECT_THAT(
      t.GetFailures(),
      ElementsAre(absl::StrCat(FailureStatusCode::kAssertionBmffHashMismatch)));
  EXPECT_THAT(t.GetInformationals(),
              ElementsAre(absl::StrCat(
                  InformationalStatusCode::kIngredientUnknownProvenance)));
}

TEST(TwoStageStatusTrackerTest, WritesStage2OnlyOnce) {
  TestValidationTracker t;
  RecordingStatusTracker tracker(t.tracker());
  TwoStageStatusTracker pending_tracker(tracker);

  pending_tracker.RecordSuccess(SuccessStatusCode::kAssertionBmffHashMatch, {});
  pending_tracker.RecordFailure(FailureStatusCode::kAssertionBmffHashMismatch,
                                {});
  pending_tracker.RecordInformational(
      InformationalStatusCode::kIngredientUnknownProvenance, {});

  pending_tracker.MoveStage1ToStage2();

  pending_tracker.WriteStage2();
  EXPECT_THAT(
      t.GetSuccesses(),
      ElementsAre(absl::StrCat(SuccessStatusCode::kAssertionBmffHashMatch)));
  EXPECT_THAT(
      t.GetFailures(),
      ElementsAre(absl::StrCat(FailureStatusCode::kAssertionBmffHashMismatch)));
  EXPECT_THAT(t.GetInformationals(),
              ElementsAre(absl::StrCat(
                  InformationalStatusCode::kIngredientUnknownProvenance)));

  pending_tracker.WriteStage2();
  EXPECT_THAT(
      t.GetSuccesses(),
      ElementsAre(absl::StrCat(SuccessStatusCode::kAssertionBmffHashMatch)));
  EXPECT_THAT(
      t.GetFailures(),
      ElementsAre(absl::StrCat(FailureStatusCode::kAssertionBmffHashMismatch)));
  EXPECT_THAT(t.GetInformationals(),
              ElementsAre(absl::StrCat(
                  InformationalStatusCode::kIngredientUnknownProvenance)));
}

TEST(TwoStageStatusTrackerTest, SavesStringOptionsForWriteStage1) {
  TestValidationTracker t;
  RecordingStatusTracker tracker(t.tracker());
  TwoStageStatusTracker pending_tracker(tracker);

  {
    std::string url = "self#jumbf=/c2pa/blah";
    std::string explanation = "some explanation";
    pending_tracker.RecordSuccess(SuccessStatusCode::kAssertionBmffHashMatch,
                                  {.url = url, .explanation = explanation});
    pending_tracker.RecordFailure(FailureStatusCode::kAssertionBmffHashMismatch,
                                  {.url = url, .explanation = explanation});
    pending_tracker.RecordInformational(
        InformationalStatusCode::kIngredientUnknownProvenance,
        {.url = url, .explanation = explanation});
  }
  pending_tracker.WriteStage1();
  EXPECT_THAT(
      t.GetSuccessStatuses(),
      ElementsAre(EqualsProto(ParseTextProtoOrDie<ValidationStatus>(R"pb(
        code: "assertion.bmffHash.match"
        url: "self#jumbf=/c2pa/blah"
        explanation: "some explanation"
      )pb"))));
  EXPECT_THAT(
      t.GetFailureStatuses(),
      ElementsAre(EqualsProto(ParseTextProtoOrDie<ValidationStatus>(R"pb(
        code: "assertion.bmffHash.mismatch"
        url: "self#jumbf=/c2pa/blah"
        explanation: "some explanation"
      )pb"))));
  EXPECT_THAT(
      t.GetInformationalStatuses(),
      ElementsAre(EqualsProto(ParseTextProtoOrDie<ValidationStatus>(R"pb(
        code: "ingredient.unknownProvenance"
        url: "self#jumbf=/c2pa/blah"
        explanation: "some explanation"
      )pb"))));
}

TEST(TwoStageStatusTrackerTest, SavesStringOptionsForWriteStage2) {
  TestValidationTracker t;
  RecordingStatusTracker tracker(t.tracker());
  TwoStageStatusTracker pending_tracker(tracker);

  {
    std::string url = "self#jumbf=/c2pa/blah";
    std::string explanation = "some explanation";
    pending_tracker.RecordSuccess(SuccessStatusCode::kAssertionBmffHashMatch,
                                  {.url = url, .explanation = explanation});
    pending_tracker.RecordFailure(FailureStatusCode::kAssertionBmffHashMismatch,
                                  {.url = url, .explanation = explanation});
    pending_tracker.RecordInformational(
        InformationalStatusCode::kIngredientUnknownProvenance,
        {.url = url, .explanation = explanation});
  }
  pending_tracker.MoveStage1ToStage2();

  pending_tracker.WriteStage2();
  EXPECT_THAT(
      t.GetSuccessStatuses(),
      ElementsAre(EqualsProto(ParseTextProtoOrDie<ValidationStatus>(R"pb(
        code: "assertion.bmffHash.match"
        url: "self#jumbf=/c2pa/blah"
        explanation: "some explanation"
      )pb"))));
  EXPECT_THAT(
      t.GetFailureStatuses(),
      ElementsAre(EqualsProto(ParseTextProtoOrDie<ValidationStatus>(R"pb(
        code: "assertion.bmffHash.mismatch"
        url: "self#jumbf=/c2pa/blah"
        explanation: "some explanation"
      )pb"))));
  EXPECT_THAT(
      t.GetInformationalStatuses(),
      ElementsAre(EqualsProto(ParseTextProtoOrDie<ValidationStatus>(R"pb(
        code: "ingredient.unknownProvenance"
        url: "self#jumbf=/c2pa/blah"
        explanation: "some explanation"
      )pb"))));
}

}  // namespace
}  // namespace credentio
