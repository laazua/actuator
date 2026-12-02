#pragma once

#include "upload/upload_config.hpp"
#include "upload/upload_io.hpp"
#include "net/logger.hpp"

#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace actuator::upload {

class UploadExecutor {
public:
    using Completion = std::function<void(UploadIoResult)>;

    explicit UploadExecutor(UploadConfig cfg = {}, actuator::log::Logger* logger = nullptr);
    ~UploadExecutor();

    UploadExecutor(const UploadExecutor&) = delete;
    UploadExecutor& operator=(const UploadExecutor&) = delete;

    void start();
    void stop();

    [[nodiscard]] bool submit(UploadIoTask task, Completion on_done);

private:
    struct Job {
        UploadIoTask task;
        Completion on_done;
    };

    void worker_loop();

    UploadConfig cfg_;
    actuator::log::Logger* logger_ = nullptr;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    bool stopped_ = false;
    bool started_ = false;
    std::deque<Job> queue_;
    std::vector<std::thread> workers_;
};

}  // namespace actuator::upload