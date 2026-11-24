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

#include "async/test_executor.h"

#include <atomic>
#include <thread>  // NOLINT(build/c++11)

#include "absl/synchronization/notification.h"
#include "gtest/gtest.h"

namespace credentio {
namespace {

TEST(ThreadPerTaskExecutorTest, RunsScheduledTaskOffCallingThread) {
  const std::thread::id caller_thread_id = std::this_thread::get_id();
  std::thread::id worker_thread_id;
  absl::Notification done;

  ThreadPerTaskExecutor executor;
  executor.Schedule([&worker_thread_id, &done]() {
    worker_thread_id = std::this_thread::get_id();
    done.Notify();
  });
  done.WaitForNotification();

  EXPECT_NE(worker_thread_id, caller_thread_id);
}

TEST(ThreadPerTaskExecutorTest, IsolatesThreadLocalStateAcrossHops) {
  static thread_local int tls_value = 0;
  tls_value = 100;

  int first_hop_initial_tls = -1;
  int second_hop_initial_tls = -1;
  absl::Notification done;

  ThreadPerTaskExecutor executor;
  executor.Schedule([&]() {
    first_hop_initial_tls = tls_value;
    tls_value = 200;
    executor.Schedule([&]() {
      second_hop_initial_tls = tls_value;
      done.Notify();
    });
  });
  done.WaitForNotification();

  EXPECT_EQ(first_hop_initial_tls, 0);
  EXPECT_EQ(second_hop_initial_tls, 0);
  tls_value = 0;
}

TEST(ThreadPerTaskExecutorTest, DestructorJoinsTransitivelyScheduledTasks) {
  std::atomic<int> completed_tasks = 0;

  {
    ThreadPerTaskExecutor executor;
    executor.Schedule([&executor, &completed_tasks]() {
      executor.Schedule([&completed_tasks]() {
        completed_tasks.fetch_add(1, std::memory_order_relaxed);
      });
      completed_tasks.fetch_add(1, std::memory_order_relaxed);
    });
  }

  EXPECT_EQ(completed_tasks.load(std::memory_order_relaxed), 2);
}

}  // namespace
}  // namespace credentio
