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

#ifndef THIRD_PARTY_CREDENTIO_ASYNC_TEST_EXECUTOR_H_
#define THIRD_PARTY_CREDENTIO_ASYNC_TEST_EXECUTOR_H_

#include <thread>  // NOLINT(build/c++11)
#include <vector>

#include "absl/base/thread_annotations.h"
#include "absl/functional/any_invocable.h"
#include "absl/synchronization/mutex.h"
#include "async/executor.h"

namespace credentio {

// Test implementation of `Executor` that dispatches each scheduled task onto a
// fresh `std::thread`.
//
// Running every continuation on a newly spawned thread ensures that
// continuations never resume on the thread that scheduled them and never
// inherit `thread_local` state (such as active tracing spans) from an earlier
// task. All spawned threads, including tasks scheduled transitively by running
// tasks, are joined on destruction.
class ThreadPerTaskExecutor : public Executor {
 public:
  ThreadPerTaskExecutor() = default;
  ThreadPerTaskExecutor(const ThreadPerTaskExecutor&) = delete;
  ThreadPerTaskExecutor& operator=(const ThreadPerTaskExecutor&) = delete;

  ~ThreadPerTaskExecutor() override;

  void Schedule(absl::AnyInvocable<void() &&> task) override;

 private:
  absl::Mutex mutex_;
  std::vector<std::thread> threads_ ABSL_GUARDED_BY(mutex_);
};

}  // namespace credentio

#endif  // THIRD_PARTY_CREDENTIO_ASYNC_TEST_EXECUTOR_H_
