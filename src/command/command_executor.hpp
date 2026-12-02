#pragma once

#include "command/command_limits.hpp"
#include "command/command_runner.hpp"
#include "net/logger.hpp"

#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace actuator::command {

class CommandExecutor {
public:
    using Completion = std::function<void(CommandResult)>;

    explicit CommandExecutor(CommandExecConfig cfg = {}, actuator::log::Logger* logger = nullptr);
    ~CommandExecutor();

    CommandExecutor(const CommandExecutor&) = delete;
    CommandExecutor& operator=(const CommandExecutor&) = delete;

    void start();
    void stop();

    // Returns false if stopped or queue full.
    [[nodiscard]] bool submit(CommandRequest req, Completion on_done);

    [[nodiscard]] size_t worker_count() const noexcept { return cfg_.worker_threads; }

private:
    struct Job {
        CommandRequest req;
        Completion on_done;
    };

    void worker_loop();

    CommandExecConfig cfg_;
    actuator::log::Logger* logger_ = nullptr;

    mutable std::mutex mu_;
    std::condition_variable cv_;
    bool stopped_ = false;
    bool started_ = false;
    std::deque<Job> queue_;
    std::vector<std::thread> workers_;
};

}  // namespace actuator::command
