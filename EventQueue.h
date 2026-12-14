// Bounded multi-producer queue. Producers never block: when the queue is full
// the item is dropped and counted, so a burst cannot grow memory without limit.
// Portable, tested on Linux.
#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <vector>

namespace watcher {

template <typename T>
class EventQueue {
public:
    explicit EventQueue(size_t capacity) : capacity_(capacity) {}

    bool Push(T item)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (items_.size() >= capacity_) {
                ++dropped_;
                return false;
            }
            items_.push_back(std::move(item));
            if (items_.size() > highWater_) highWater_ = items_.size();
        }
        ready_.notify_one();
        return true;
    }

    // Waits up to `timeout` for at least one item, then takes everything queued.
    std::vector<T> PopAll(std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait_for(lock, timeout, [this] { return !items_.empty() || closed_; });
        std::vector<T> out(std::make_move_iterator(items_.begin()), std::make_move_iterator(items_.end()));
        items_.clear();
        return out;
    }

    void Close()
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
        }
        ready_.notify_all();
    }

    uint64_t dropped() const { std::lock_guard<std::mutex> lock(mutex_); return dropped_; }
    size_t highWater() const { std::lock_guard<std::mutex> lock(mutex_); return highWater_; }

private:
    const size_t capacity_;
    mutable std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<T> items_;
    uint64_t dropped_ = 0;
    size_t highWater_ = 0;
    bool closed_ = false;
};

}  // namespace watcher
