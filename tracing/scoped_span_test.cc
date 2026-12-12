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

#include "tracing/scoped_span.h"

#include <atomic>
#include <memory>
#include <optional>
#include <string>
#include <thread>  // NOLINT(build/c++11)
#include <utility>

#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "tracing/span.h"
#include "tracing/thread_context.h"

namespace credentio_tracing {
namespace {

using ::testing::InSequence;
using ::testing::StrictMock;

class MockSpan : public Span {
 public:
  MOCK_METHOD(void, SetAttribute, (absl::string_view key, AttributeValue value),
              (override));
  MOCK_METHOD(void, AddEvent, (absl::string_view name), (override));
  MOCK_METHOD(void, SetStatus, (const absl::Status& status), (override));
  MOCK_METHOD(void, End, (), (override));
};

TEST(ScopedSpanTest, CallsEndOnDestruction) {
  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  EXPECT_CALL(*raw_span, End());
  {
    ScopedSpan scoped_span(std::move(mock_span));
    EXPECT_EQ(scoped_span.get(), raw_span);
    EXPECT_EQ(scoped_span.operator->(), raw_span);
  }
}

TEST(ScopedSpanTest, ForwardsSetStatus) {
  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  absl::Status test_status = absl::InternalError("test error");
  EXPECT_CALL(*raw_span, SetStatus(test_status));
  EXPECT_CALL(*raw_span, End());

  ScopedSpan scoped_span(std::move(mock_span));
  scoped_span.SetStatus(test_status);
}

TEST(ScopedSpanTest, MoveConstructorTransfersOwnership) {
  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  EXPECT_CALL(*raw_span, End());
  {
    ScopedSpan scoped1(std::move(mock_span));
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);

    ScopedSpan scoped2(std::move(scoped1));

    EXPECT_EQ(scoped1.get(), nullptr);  // NOLINT(bugprone-use-after-move)
    EXPECT_EQ(scoped2.get(), raw_span);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
  }
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);
}

TEST(ScopedSpanTest, MoveAssignmentTransfersOwnership) {
  auto mock_span1 = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span1 = mock_span1.get();

  auto mock_span2 = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span2 = mock_span2.get();

  EXPECT_CALL(*raw_span1, End());
  EXPECT_CALL(*raw_span2, End());

  {
    ScopedSpan scoped1(std::move(mock_span1));
    ScopedSpan scoped2(std::move(mock_span2));
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span2);

    scoped2 = std::move(scoped1);
    EXPECT_EQ(scoped1.get(), nullptr);  // NOLINT(bugprone-use-after-move)
    EXPECT_EQ(scoped2.get(), raw_span1);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span1);
  }
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);
}

TEST(ScopedSpanTest, MoveAssignmentOrderAndSequence) {
  auto mock_span1 = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span1 = mock_span1.get();

  auto mock_span2 = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span2 = mock_span2.get();

  InSequence seq;
  EXPECT_CALL(*raw_span2, End());
  EXPECT_CALL(*raw_span1, End());

  {
    ScopedSpan scoped1(std::move(mock_span1));
    ScopedSpan scoped2(std::move(mock_span2));

    scoped2 = std::move(scoped1);
  }
}

TEST(ScopedSpanTest, MoveAssignmentToNullSpan) {
  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  EXPECT_CALL(*raw_span, End());

  {
    ScopedSpan scoped1(std::move(mock_span));
    ScopedSpan scoped2(nullptr);

    scoped2 = std::move(scoped1);
    EXPECT_EQ(scoped1.get(), nullptr);  // NOLINT(bugprone-use-after-move)
    EXPECT_EQ(scoped2.get(), raw_span);
  }
}

TEST(ScopedSpanTest, SelfMoveAssignment) {
  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  EXPECT_CALL(*raw_span, End()).Times(1);

  {
    ScopedSpan scoped(std::move(mock_span));
    ScopedSpan& scoped_ref = scoped;
    scoped = std::move(scoped_ref);
    EXPECT_EQ(scoped.get(), raw_span);
  }
}

TEST(ScopedSpanTest, NullPointerSafe) {
  ScopedSpan null_scoped(nullptr);
  EXPECT_EQ(null_scoped.get(), nullptr);

  // SetStatus on null span should not crash
  null_scoped.SetStatus(absl::OkStatus());
  // Destruction of null span should not crash
}

TEST(ScopedSpanTest, NestedSpanHierarchyRestoresParent) {
  auto mock_outer = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_outer = mock_outer.get();

  auto mock_inner = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_inner = mock_inner.get();

  EXPECT_CALL(*raw_inner, End());
  EXPECT_CALL(*raw_outer, End());

  EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);
  {
    ScopedSpan outer(std::move(mock_outer));
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_outer);

    {
      ScopedSpan inner(std::move(mock_inner));
      EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_inner);
    }

    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_outer);
  }
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);
}

TEST(ScopedSpanTest, MovedFromScopedSpanDestructionDoesNotRestoreSpan) {
  MockSpan outer_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();
  EXPECT_CALL(*raw_span, End());

  {
    std::optional<ScopedSpan> scoped2;
    {
      ScopedSpan scoped1(std::move(mock_span));
      EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);

      scoped2.emplace(std::move(scoped1));
      EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
      // scoped1 is destroyed here at end of inner scope.
    }
    // Destruction of moved-from scoped1 must not unbind raw_span or restore
    // outer_span.
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
  }

  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
  ThreadContext::SetCurrentSpan(nullptr);
}

TEST(ScopedSpanTest, MoveAssignmentIntoInactiveScopedSpanActivatesTarget) {
  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();
  EXPECT_CALL(*raw_span, End());

  ScopedSpan target(nullptr);
  {
    ScopedSpan sink(std::move(target));
  }
  // target is now inactive.
  EXPECT_EQ(target.get(), nullptr);  // NOLINT(bugprone-use-after-move)
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);

  {
    ScopedSpan source(std::move(mock_span));
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);

    // Assigning active source into inactive target must activate target.
    target = std::move(source);
    EXPECT_EQ(target.get(), raw_span);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
  }
  // source went out of scope (inactive).
  // target remains active in outer scope with raw_span.
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
}

TEST(ScopedSpanTest, MoveAssignmentFromInactiveScopedSpanDeactivatesTarget) {
  MockSpan outer_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();
  EXPECT_CALL(*raw_span, End());

  {
    ScopedSpan inactive_scoped(nullptr);
    {
      ScopedSpan sink(std::move(inactive_scoped));
    }
    // inactive_scoped is now inactive.
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);

    ScopedSpan active_scoped(std::move(mock_span));
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);

    // Assigning inactive into active must end active_scoped's span,
    // restore outer_span, and deactivate active_scoped.
    active_scoped =
        std::move(inactive_scoped);  // NOLINT(bugprone-use-after-move)
    EXPECT_EQ(active_scoped.get(), nullptr);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
  }

  // Destruction of deactivated active_scoped must not change ThreadContext.
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
  ThreadContext::SetCurrentSpan(nullptr);
}

TEST(ScopedSpanTest, RawSpanConstructorBindsAndUnbindsWithoutCallingEnd) {
  StrictMock<MockSpan> raw_span;
  // No End() call expected for non-owning ScopedSpan(Span*).

  EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);
  {
    ScopedSpan scoped(&raw_span);
    EXPECT_EQ(scoped.get(), &raw_span);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &raw_span);
  }
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);
}

TEST(ScopedSpanTest, RawSpanConstructorWithNullAndActiveContext) {
  StrictMock<MockSpan> outer_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  {
    ScopedSpan null_scoped(static_cast<Span*>(nullptr));
    EXPECT_EQ(null_scoped.get(), nullptr);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
  }

  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
  ThreadContext::SetCurrentSpan(nullptr);
}

TEST(ScopedSpanTest, UniquePtrConstructorWithNullAndActiveContext) {
  StrictMock<MockSpan> outer_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  {
    ScopedSpan null_scoped(std::unique_ptr<Span>(nullptr));
    EXPECT_EQ(null_scoped.get(), nullptr);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
  }

  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
  ThreadContext::SetCurrentSpan(nullptr);
}

TEST(ScopedSpanTest, MoveConstructorWithRawSpan) {
  StrictMock<MockSpan> raw_span;

  {
    ScopedSpan scoped1(&raw_span);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &raw_span);

    ScopedSpan scoped2(std::move(scoped1));
    EXPECT_EQ(scoped1.get(), nullptr);  // NOLINT(bugprone-use-after-move)
    EXPECT_EQ(scoped2.get(), &raw_span);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &raw_span);
  }

  EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);
}

TEST(ScopedSpanTest, MoveAssignmentWithRawSpan) {
  StrictMock<MockSpan> raw_span1;
  StrictMock<MockSpan> raw_span2;

  {
    ScopedSpan scoped1(&raw_span1);
    ScopedSpan scoped2(&raw_span2);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &raw_span2);

    scoped2 = std::move(scoped1);
    EXPECT_EQ(scoped1.get(), nullptr);  // NOLINT(bugprone-use-after-move)
    EXPECT_EQ(scoped2.get(), &raw_span1);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &raw_span1);
  }

  EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);
}

TEST(ScopedSpanTest, ReleaseTransfersOwnershipWhileKeepingThreadContextActive) {
  StrictMock<MockSpan> outer_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  ReleasedSpan released_span;
  {
    ScopedSpan scoped(std::move(mock_span));
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);

    released_span = scoped.Release();
    ASSERT_TRUE(released_span);
    ASSERT_EQ(released_span.get(), raw_span);
    // After Release(), the ScopedSpan clears its own pointer and ownership,
    // while keeping the span bound in ThreadContext until the scope exits.
    EXPECT_EQ(scoped.get(), nullptr);
    EXPECT_EQ(scoped.operator->(), nullptr);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);

    // Releasing again or calling SetStatus on the ScopedSpan are no-ops.
    ReleasedSpan second_release = scoped.Release();
    EXPECT_FALSE(second_release);
    EXPECT_EQ(second_release.get(), nullptr);
    scoped.SetStatus(absl::InternalError("ignored"));

    // Child spans started before the lexical scope exits still nest under the
    // released span and restore it when they exit.
    StrictMock<MockSpan> child_span;
    {
      ScopedSpan child_scoped(&child_span);
      EXPECT_EQ(ThreadContext::GetCurrentSpan(), &child_span);
    }
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
  }

  // When `scoped` goes out of scope after Release(), ThreadContext is restored
  // to `previous_span_` (`outer_span`) and End() is still not called on the
  // released span.
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);

  // The released span can be ended later (e.g. in an async callback) via
  // EndWithStatus() without affecting ThreadContext.
  absl::Status callback_status = absl::UnavailableError("async failure");
  InSequence seq;
  EXPECT_CALL(*raw_span, SetStatus(callback_status));
  EXPECT_CALL(*raw_span, End());
  released_span.EndWithStatus(callback_status);
  EXPECT_FALSE(released_span);
  EXPECT_EQ(released_span.get(), nullptr);
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);

  ThreadContext::SetCurrentSpan(nullptr);
}

TEST(ScopedSpanTest, PostReleaseEndWithStatusDoesNotMutateOrEndReleasedSpan) {
  StrictMock<MockSpan> outer_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  ReleasedSpan released_span;
  {
    ScopedSpan scoped(std::move(mock_span));
    released_span = scoped.Release();
    ASSERT_TRUE(released_span);

    scoped.SetStatus(absl::InternalError("ignored"));
    scoped.EndWithStatus(absl::InvalidArgumentError("ignored"));
    EXPECT_EQ(scoped.get(), nullptr);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
  }
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);

  EXPECT_CALL(*raw_span, End()).Times(1);
  released_span.End();
  EXPECT_FALSE(released_span);

  ThreadContext::SetCurrentSpan(nullptr);
}

TEST(ScopedSpanTest,
     ReleasedSpanEndInlineRestoresThreadContextBeforeScopeExit) {
  StrictMock<MockSpan> outer_span;
  StrictMock<MockSpan> subsequent_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  absl::Status callback_status = absl::UnavailableError("inline failure");
  {
    InSequence seq;
    EXPECT_CALL(*raw_span, SetStatus(callback_status));
    EXPECT_CALL(*raw_span, End());
  }

  {
    ScopedSpan scoped(std::move(mock_span));
    ReleasedSpan released_span = scoped.Release();
    ASSERT_EQ(ThreadContext::GetCurrentSpan(), raw_span);

    released_span.EndWithStatus(callback_status);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);

    // Exiting `scoped` must not clobber a subsequent span bound after inline
    // completion.
    ThreadContext::SetCurrentSpan(&subsequent_span);
  }
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &subsequent_span);

  ThreadContext::SetCurrentSpan(nullptr);
}

class LifetimeTrackingSpan : public Span {
 public:
  LifetimeTrackingSpan(std::atomic<bool>* destroyed,
                       std::atomic<int>* end_count)
      : destroyed_(destroyed), end_count_(end_count) {}
  ~LifetimeTrackingSpan() override {
    destroyed_->store(true, std::memory_order_release);
  }

  void SetAttribute(absl::string_view, AttributeValue) override {}
  void AddEvent(absl::string_view) override {}
  void SetStatus(const absl::Status&) override {}
  void End() override { end_count_->fetch_add(1, std::memory_order_release); }

 private:
  std::atomic<bool>* destroyed_;
  std::atomic<int>* end_count_;
};

TEST(ScopedSpanTest,
     ReleasedSpanKeepsSpanAliveAcrossThreadsUntilScopedSpanExits) {
  StrictMock<MockSpan> outer_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  std::atomic<bool> destroyed{false};
  std::atomic<int> end_count{0};
  auto tracked_span =
      std::make_unique<LifetimeTrackingSpan>(&destroyed, &end_count);
  LifetimeTrackingSpan* raw_span = tracked_span.get();

  {
    ScopedSpan scoped(std::move(tracked_span));
    ReleasedSpan released = scoped.Release();

    std::thread worker([released = std::move(released)]() mutable {
      released.EndWithStatus(absl::OkStatus());
    });
    worker.join();

    // Even though the worker thread has ended and destroyed `ReleasedSpan`,
    // `scoped` keeps the `Span` alive while it remains bound in ThreadContext.
    EXPECT_EQ(end_count.load(std::memory_order_acquire), 1);
    EXPECT_FALSE(destroyed.load(std::memory_order_acquire));
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
  }

  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
  EXPECT_TRUE(destroyed.load(std::memory_order_acquire));
  ThreadContext::SetCurrentSpan(nullptr);
}

TEST(ScopedSpanTest, ReAdoptingReleasedSpanInlineUnwindsCleanly) {
  StrictMock<MockSpan> outer_span;
  StrictMock<MockSpan> subsequent_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  // Case 1: Re-adopted span ends via inner ScopedSpan::EndWithStatus().
  {
    auto mock_span = std::make_unique<StrictMock<MockSpan>>();
    MockSpan* raw_span = mock_span.get();
    absl::Status status = absl::AbortedError("re-adopted");
    {
      InSequence seq;
      EXPECT_CALL(*raw_span, SetStatus(status));
      EXPECT_CALL(*raw_span, End());
    }

    {
      ScopedSpan outer(std::move(mock_span));
      ReleasedSpan released = outer.Release();
      {
        ScopedSpan inner(std::move(released));
        EXPECT_EQ(inner.get(), raw_span);
        EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
        inner.EndWithStatus(status);
        EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
      }
      ThreadContext::SetCurrentSpan(&subsequent_span);
    }
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &subsequent_span);
    ThreadContext::SetCurrentSpan(&outer_span);
  }

  // Case 2: Re-adopted span is released again and ended inline.
  {
    auto mock_span = std::make_unique<StrictMock<MockSpan>>();
    MockSpan* raw_span = mock_span.get();
    EXPECT_CALL(*raw_span, End()).Times(1);

    {
      ScopedSpan outer(std::move(mock_span));
      ReleasedSpan r1 = outer.Release();
      {
        ScopedSpan inner(std::move(r1));
        EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
        ReleasedSpan r2 = inner.Release();
        r2.End();
        EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
      }
      ThreadContext::SetCurrentSpan(&subsequent_span);
    }
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &subsequent_span);
  }

  ThreadContext::SetCurrentSpan(nullptr);
}

TEST(ScopedSpanTest, ReAdoptingReleasedSpanAcrossThreadsBindsAndReReleases) {
  StrictMock<MockSpan> outer_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  absl::Status final_status = absl::OkStatus();
  {
    InSequence seq;
    EXPECT_CALL(*raw_span, SetStatus(final_status));
    EXPECT_CALL(*raw_span, End());
  }

  {
    ScopedSpan outer(std::move(mock_span));
    ReleasedSpan r1 = outer.Release();
    ReleasedSpan r2;

    std::thread worker1([r1 = std::move(r1), &r2, raw_span]() mutable {
      StrictMock<MockSpan> worker1_outer;
      ThreadContext::SetCurrentSpan(&worker1_outer);
      {
        ScopedSpan inner(std::move(r1));
        EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
        StrictMock<MockSpan> child;
        {
          ScopedSpan child_scoped(&child);
          EXPECT_EQ(ThreadContext::GetCurrentSpan(), &child);
        }
        EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
        r2 = inner.Release();
      }
      EXPECT_EQ(ThreadContext::GetCurrentSpan(), &worker1_outer);
      ThreadContext::SetCurrentSpan(nullptr);
    });
    worker1.join();

    std::thread worker2([r2 = std::move(r2), &final_status]() mutable {
      EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);
      r2.EndWithStatus(final_status);
      EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);
    });
    worker2.join();

    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);
  }

  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);
  ThreadContext::SetCurrentSpan(nullptr);
}

TEST(ScopedSpanTest, ReleaseOnNonOwningOrNullScopedSpanReturnsEmpty) {
  StrictMock<MockSpan> raw_span;
  {
    ScopedSpan non_owning(&raw_span);
    ReleasedSpan released = non_owning.Release();
    EXPECT_FALSE(released);
    EXPECT_EQ(released.get(), nullptr);
    EXPECT_EQ(non_owning.get(), &raw_span);
  }
  {
    ScopedSpan null_scoped(nullptr);
    ReleasedSpan released = null_scoped.Release();
    EXPECT_FALSE(released);
    EXPECT_EQ(released.get(), nullptr);
  }
  {
    auto mock_span = std::make_unique<StrictMock<MockSpan>>();
    EXPECT_CALL(*mock_span, End()).Times(1);
    ScopedSpan ended(std::move(mock_span));
    ended.End();
    ReleasedSpan released = ended.Release();
    EXPECT_FALSE(released);
    EXPECT_EQ(released.get(), nullptr);
  }
}

TEST(ScopedSpanTest, ReleasedSpanDestructorEndsUnendedSpan) {
  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  EXPECT_CALL(*raw_span, End()).Times(1);
  {
    ScopedSpan scoped(std::move(mock_span));
    ReleasedSpan released = scoped.Release();
    EXPECT_TRUE(released);
  }
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), nullptr);
}

TEST(ScopedSpanTest, EndEndsSpanAndRestoresThreadContextImmediately) {
  StrictMock<MockSpan> outer_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  EXPECT_CALL(*raw_span, End()).Times(1);
  {
    ScopedSpan scoped(std::move(mock_span));
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);

    scoped.End();
    EXPECT_EQ(scoped.get(), nullptr);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);

    // Subsequent calls and destruction must be no-ops.
    scoped.End();
    scoped.SetStatus(absl::InternalError("ignored"));
  }
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);

  ThreadContext::SetCurrentSpan(nullptr);
}

TEST(ScopedSpanTest, EndWithStatusSetsStatusEndsSpanAndRestoresThreadContext) {
  StrictMock<MockSpan> outer_span;
  ThreadContext::SetCurrentSpan(&outer_span);

  auto mock_span = std::make_unique<StrictMock<MockSpan>>();
  MockSpan* raw_span = mock_span.get();

  absl::Status error_status = absl::InvalidArgumentError("bad input");
  {
    InSequence seq;
    EXPECT_CALL(*raw_span, SetStatus(error_status));
    EXPECT_CALL(*raw_span, End());
  }
  {
    ScopedSpan scoped(std::move(mock_span));
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), raw_span);

    scoped.EndWithStatus(error_status);
    EXPECT_EQ(scoped.get(), nullptr);
    EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);

    // Subsequent calls and destruction must be no-ops.
    scoped.EndWithStatus(absl::InternalError("ignored"));
  }
  EXPECT_EQ(ThreadContext::GetCurrentSpan(), &outer_span);

  ThreadContext::SetCurrentSpan(nullptr);
}

}  // namespace
}  // namespace credentio_tracing
