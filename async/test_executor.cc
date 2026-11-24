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

#include <thread>  // NOLINT(build/c++11)
#include <utility>
#include <vector>

#include "absl/functional/any_invocable.h"
#include "absl/synchronization/mutex.h"

namespace credentio {

ThreadPerTaskExecutor::~ThreadPerTaskExecutor() {
  while (true) {
    std::vector<std::thread> threads;
    {
      absl::MutexLock lock(mutex_);
      if (threads_.empty()) {
        break;
      }
      threads = std::move(threads_);
    }
    for (std::thread& thread : threads) {
      if (thread.joinable()) {
        thread.join();
      }
    }
  }
}

void ThreadPerTaskExecutor::Schedule(absl::AnyInvocable<void() &&> task) {
  absl::MutexLock lock(mutex_);
  threads_.emplace_back(std::move(task));
}

}  // namespace credentio
