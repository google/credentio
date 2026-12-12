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

#ifndef THIRD_PARTY_CREDENTIO_TRACING_SCOPED_SPAN_H_
#define THIRD_PARTY_CREDENTIO_TRACING_SCOPED_SPAN_H_

#include <memory>

#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "tracing/span.h"

namespace credentio_tracing {

class ReleasedSpan;

// RAII container for managing Span object lifetimes and thread-local stack
// binding.
//
// Automatically calls End() on the wrapped Span when ScopedSpan is destroyed,
// unless ownership has been moved or released, and maintains the implicit
// parent-child span hierarchy on the current thread.
class ScopedSpan {
 public:
  // Binds an existing Span pointer as active in ThreadContext for this scope.
  explicit ScopedSpan(Span* span);

  // Wraps an existing Span unique pointer and sets it as active in
  // ThreadContext.
  explicit ScopedSpan(std::unique_ptr<Span> span);

  // Re-adopts a `ReleasedSpan` into a `ScopedSpan` on the current thread.
  //
  // When invoked inline on the originating thread while the released span is
  // still top-of-stack in `ThreadContext`, this takes over the originating
  // `ThreadContext` binding so destruction or `End()` restores the original
  // parent span immediately. Otherwise it binds the span on the current thread
  // for the duration of this scope.
  explicit ScopedSpan(ReleasedSpan span);

  // Automatically invokes End() on the contained span (if owned) and restores
  // the previous active span upon destruction.
  ~ScopedSpan();

  ScopedSpan(ScopedSpan&& other) noexcept;
  ScopedSpan& operator=(ScopedSpan&& other) noexcept;
  ScopedSpan(const ScopedSpan&) = delete;
  ScopedSpan& operator=(const ScopedSpan&) = delete;

  // Returns a raw pointer to the underlying Span without releasing ownership.
  Span* get() const { return span_; }

  // Releases span completion ownership into a lifetime-safe `ReleasedSpan`
  // handle for async callbacks while keeping the underlying `Span` alive via
  // shared ownership while bound in `ThreadContext`.
  //
  // Clears `span_` and ownership on this `ScopedSpan` so post-release calls to
  // `get()` and `operator->()` return `nullptr`, `SetStatus()` is a no-op, and
  // `End()` / `EndWithStatus()` only restore `ThreadContext` without mutating
  // or ending the released `Span`.
  //
  // Returns an empty `ReleasedSpan` if this `ScopedSpan` does not own a `Span`
  // (non-owning raw `Span*`, `nullptr`, already ended, moved-from, or already
  // released).
  [[nodiscard]] ReleasedSpan Release();

  // Member access operator forwarding calls to the underlying Span.
  Span* operator->() const { return span_; }

  // Convenience method to set status on the underlying span if valid.
  void SetStatus(const absl::Status& status) {
    if (span_) {
      span_->SetStatus(status);
    }
  }

  // Ends the underlying span (if owned) and restores the previous active span
  // in ThreadContext immediately. Subsequent calls and destruction are no-ops.
  void End() { Teardown(); }

  // Sets status on the underlying span, ends it (if owned), and restores the
  // previous active span in ThreadContext immediately. Subsequent calls and
  // destruction are no-ops.
  void EndWithStatus(const absl::Status& status) {
    SetStatus(status);
    Teardown();
  }

 private:
  friend class ReleasedSpan;
  struct ThreadBinding;

  void Teardown();

  std::unique_ptr<Span> owned_span_;
  std::shared_ptr<Span> shared_span_;
  std::shared_ptr<ThreadBinding> binding_;
  Span* span_ = nullptr;
  Span* previous_span_ = nullptr;
  bool active_ = true;
  bool owns_end_ = false;
};

// Move-only handle for a `Span` released from a `ScopedSpan` for asynchronous
// completion.
//
// Keeps the underlying `Span` alive until both the `ReleasedSpan` and any
// originating `ScopedSpan` still holding it in `ThreadContext` have finished.
// Calling `End()` or `EndWithStatus()` (or letting `ReleasedSpan` go out of
// scope) ends the `Span` and immediately unbinds it from the originating
// thread's `ThreadContext` if it ran inline while still top-of-stack.
class ReleasedSpan {
 public:
  ReleasedSpan() = default;
  ~ReleasedSpan();

  ReleasedSpan(ReleasedSpan&& other) noexcept = default;
  ReleasedSpan& operator=(ReleasedSpan&& other) noexcept;
  ReleasedSpan(const ReleasedSpan&) = delete;
  ReleasedSpan& operator=(const ReleasedSpan&) = delete;

  explicit operator bool() const { return span_ != nullptr; }

  Span* get() const { return span_.get(); }

  void SetAttribute(absl::string_view key, AttributeValue value);
  void AddEvent(absl::string_view name);
  void SetStatus(const absl::Status& status);
  void End();
  void EndWithStatus(const absl::Status& status);

 private:
  friend class ScopedSpan;

  ReleasedSpan(std::shared_ptr<Span> span,
               std::shared_ptr<ScopedSpan::ThreadBinding> binding);

  void UnbindOriginatingThreadIfActive();

  std::shared_ptr<Span> span_;
  std::shared_ptr<ScopedSpan::ThreadBinding> binding_;
};

}  // namespace credentio_tracing

#endif  // THIRD_PARTY_CREDENTIO_TRACING_SCOPED_SPAN_H_
