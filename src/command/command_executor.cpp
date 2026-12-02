#include "command/command_executor.hpp"

#include <exception>
#include <utility>

namespace actuator::command {

CommandExecutor::CommandExecutor(CommandExecConfig cfg, actuator::log::Logger* logger)
    : cfg_(cfg), logger_(logger) {
    if (cfg_.worker_threads == 0) {
        cfg_.worker_threads = 1;
    }
    if (cfg_.max_queue_size == 0) {
        cfg_.max_queue_size = 1;
    }
    start();
}

CommandExecutor::~CommandExecutor() {
    stop();
}

void CommandExecutor::start() {
    std::lock_guard<std::mutex> lk(mu_);
    if (started_) {
        return;
    }
    stopped_ = false;
    started_ = true;
    workers_.clear();
    workers_.reserve(cfg_.worker_threads);
    for (size_t i = 0; i < cfg_.worker_threads; ++i) {
        workers_.emplace_back([this] { worker_loop(); });
    }
}

void CommandExecutor::stop() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!started_) {
            return;
        }
        stopped_ = true;
    }
    cv_.notify_all();
    for (auto& t : workers_) {
        if (t.joinable()) {
            t.join();
        }
    }
    workers_.clear();
    {
        std::lock_guard<std::mutex> lk(mu_);
        started_ = false;
        // queue_ should be empty by design; clear defensively
        queue_.clear();
    }
}

bool CommandExecutor::submit(CommandRequest req, Completion on_done) {
    if (!on_done) {
        return false;
    }
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (stopped_ || !started_ || queue_.size() >= cfg_.max_queue_size) {
            return false;
        }
        queue_.push_back(Job{std::move(req), std::move(on_done)});
    }
    cv_.notify_one();
    return true;
}

void CommandExecutor::worker_loop() {
    while (true) {
        Job job;
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait(lk, [this] { return stopped_ || !queue_.empty(); });
            if (queue_.empty()) {
                if (stopped_) {
                    return;
                }
                continue;
            }
            job = std::move(queue_.front());
            queue_.pop_front();
        }

        CommandResult result;
        try {
            result = CommandRunner::Run(job.req, cfg_, logger_);
        } catch (...) {
            result = CommandResult{};
            result.ok = false;
            result.code = actuator::protocol::ProtocolErrorCode::InternalError;
            result.exit_code = -1;
            result.request_id = job.req.request_id;
            result.conn_id = job.req.conn_id;
            result.idempotency_key = job.req.idempotency_key;
        }

        try {
            job.on_done(std::move(result));
        } catch (...) {
            if (logger_ != nullptr) {
                logger_->log(actuator::log::LogLevel::Error,
                             "event=command_exec_error stage=completion_callback code=INTERNAL_ERROR");
            }
        }
    }
}

}  // namespace actuator::command
