#include "upload/upload_executor.hpp"

#include "upload/upload_io.hpp"

#include <exception>
#include <utility>

namespace actuator::upload {

UploadExecutor::UploadExecutor(UploadConfig cfg, actuator::log::Logger* logger)
    : cfg_(std::move(cfg)), logger_(logger) {}

UploadExecutor::~UploadExecutor() { stop(); }

void UploadExecutor::start() {
    std::lock_guard<std::mutex> lk(mu_);
    if (started_) return;
    stopped_ = false;
    started_ = true;
    const size_t n = cfg_.worker_threads == 0 ? 1 : cfg_.worker_threads;
    workers_.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        workers_.emplace_back([this] { worker_loop(); });
    }
}

void UploadExecutor::stop() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!started_) {
            stopped_ = true;
            return;
        }
        stopped_ = true;
    }
    cv_.notify_all();
    for (auto& t : workers_) {
        if (t.joinable()) t.join();
    }
    workers_.clear();
    std::lock_guard<std::mutex> lk(mu_);
    started_ = false;
    queue_.clear();
}

bool UploadExecutor::submit(UploadIoTask task, Completion on_done) {
    if (!on_done) return false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!started_ || stopped_) return false;
        if (queue_.size() >= cfg_.max_queue_size) return false;
        queue_.push_back(Job{std::move(task), std::move(on_done)});
    }
    cv_.notify_one();
    return true;
}

void UploadExecutor::worker_loop() {
    while (true) {
        Job job;
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait(lk, [this] { return stopped_ || !queue_.empty(); });
            if (stopped_ && queue_.empty()) return;
            job = std::move(queue_.front());
            queue_.pop_front();
        }
        UploadIoResult result;
        try {
            result = ExecuteUploadIo(job.task);
        } catch (...) {
            result.ok = false;
            result.code = actuator::protocol::ProtocolErrorCode::InternalError;
            result.stage = "exception";
            result.reason = "internal_error";
        }
        try {
            job.on_done(std::move(result));
        } catch (...) {
            // completion must not kill worker
        }
    }
}

}  // namespace actuator::upload