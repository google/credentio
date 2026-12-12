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
#include <utility>

#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "tracing/span.h"
#include "tracing/thread_context.h"

namespace credentio_tracing {
namespace {

const void* CurrentThreadToken() {
  thread_local char token = 0;
  return &token;
}

}  // namespace

struct ScopedSpan::ThreadBinding {
  Span* span = nullptr;
  Span* previous_span = nullptr;
  const void* owner_thread = nullptr;
  std::atomic<bool> active{false};
};

ReleasedSpan::ReleasedSpan(std::shared_ptr<Span> span,
                           std::shared_ptr<ScopedSpan::ThreadBinding> binding)
    : span_(std::move(span)), binding_(std::move(binding)) {}

ReleasedSpan::~ReleasedSpan() { End(); }

ReleasedSpan& ReleasedSpan::operator=(ReleasedSpan&& other) noexcept {
  if (this != &other) {
    End();
    span_ = std::move(other.span_);
    binding_ = std::move(other.binding_);
  }
  return *this;
}

void ReleasedSpan::SetAttribute(absl::string_view key, AttributeValue value) {
  if (span_) {
    span_->SetAttribute(key, std::move(value));
  }
}

void ReleasedSpan::AddEvent(absl::string_view name) {
  if (span_) {
    span_->AddEvent(name);
  }
}

void ReleasedSpan::SetStatus(const absl::Status& status) {
  if (span_) {
    span_->SetStatus(status);
  }
}

void ReleasedSpan::UnbindOriginatingThreadIfActive() {
  if (binding_ && binding_->owner_thread == CurrentThreadToken() &&
      ThreadContext::GetCurrentSpan() == binding_->span &&
      binding_->active.exchange(false, std::memory_order_acq_rel)) {
    ThreadContext::SetCurrentSpan(binding_->previous_span);
  }
  binding_.reset();
}

void ReleasedSpan::End() {
  if (!span_) {
    return;
  }
  span_->End();
  UnbindOriginatingThreadIfActive();
  span_.reset();
}

void ReleasedSpan::EndWithStatus(const absl::Status& status) {
  if (!span_) {
    return;
  }
  span_->SetStatus(status);
  End();
}

ScopedSpan::ScopedSpan(Span* span)
    : span_(span), previous_span_(ThreadContext::GetCurrentSpan()) {
  if (span_) {
    ThreadContext::SetCurrentSpan(span_);
  }
}

ScopedSpan::ScopedSpan(std::unique_ptr<Span> span)
    : owned_span_(std::move(span)),
      span_(owned_span_.get()),
      previous_span_(ThreadContext::GetCurrentSpan()),
      owns_end_(span_ != nullptr) {
  if (span_) {
    ThreadContext::SetCurrentSpan(span_);
  }
}

ScopedSpan::ScopedSpan(ReleasedSpan span) {
  if (!span.span_) {
    previous_span_ = ThreadContext::GetCurrentSpan();
    return;
  }
  shared_span_ = std::move(span.span_);
  span_ = shared_span_.get();
  owns_end_ = true;
  if (span.binding_ && span.binding_->owner_thread == CurrentThreadToken() &&
      ThreadContext::GetCurrentSpan() == span_ &&
      span.binding_->active.exchange(false, std::memory_order_acq_rel)) {
    previous_span_ = span.binding_->previous_span;
  } else {
    previous_span_ = ThreadContext::GetCurrentSpan();
    ThreadContext::SetCurrentSpan(span_);
  }
  span.binding_.reset();
}

ReleasedSpan ScopedSpan::Release() {
  if (!owns_end_) {
    return ReleasedSpan();
  }
  if (!shared_span_) {
    shared_span_ = std::move(owned_span_);
  }
  auto binding = std::make_shared<ThreadBinding>();
  binding->span = shared_span_.get();
  binding->previous_span = previous_span_;
  binding->owner_thread = CurrentThreadToken();
  binding->active.store(active_, std::memory_order_release);
  binding_ = binding;
  span_ = nullptr;
  owns_end_ = false;
  return ReleasedSpan(shared_span_, std::move(binding));
}

void ScopedSpan::Teardown() {
  if (!active_) {
    return;
  }
  if (owns_end_) {
    if (owned_span_) {
      owned_span_->End();
      owned_span_.reset();
    } else if (shared_span_) {
      shared_span_->End();
    }
    owns_end_ = false;
  }
  span_ = nullptr;
  if (binding_) {
    if (binding_->active.exchange(false, std::memory_order_acq_rel)) {
      ThreadContext::SetCurrentSpan(binding_->previous_span);
    }
    binding_.reset();
  } else {
    ThreadContext::SetCurrentSpan(previous_span_);
  }
  shared_span_.reset();
  active_ = false;
}

ScopedSpan::~ScopedSpan() { Teardown(); }

ScopedSpan::ScopedSpan(ScopedSpan&& other) noexcept
    : owned_span_(std::move(other.owned_span_)),
      shared_span_(std::move(other.shared_span_)),
      binding_(std::move(other.binding_)),
      span_(std::exchange(other.span_, nullptr)),
      previous_span_(std::exchange(other.previous_span_, nullptr)),
      active_(std::exchange(other.active_, false)),
      owns_end_(std::exchange(other.owns_end_, false)) {
  // NOMUTANTS -- Defensive cleanup; previous_span_ is private and only accessed
  // when active_ is true.
}

ScopedSpan& ScopedSpan::operator=(ScopedSpan&& other) noexcept {
  if (this != &other) {
    Teardown();
    owned_span_ = std::move(other.owned_span_);
    shared_span_ = std::move(other.shared_span_);
    binding_ = std::move(other.binding_);
    span_ = std::exchange(other.span_, nullptr);
    // NOMUTANTS -- Defensive cleanup; previous_span_ is private and only
    // accessed when active_ is true.
    previous_span_ = std::exchange(other.previous_span_, nullptr);
    active_ = std::exchange(other.active_, false);
    owns_end_ = std::exchange(other.owns_end_, false);
    if (active_) {
      if (span_) {
        ThreadContext::SetCurrentSpan(span_);
      } else if (binding_ && binding_->active.load(std::memory_order_acquire)) {
        ThreadContext::SetCurrentSpan(binding_->span);
      }
    }
  }
  return *this;
}

}  // namespace credentio_tracing
