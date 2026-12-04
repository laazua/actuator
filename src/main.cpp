#include "app/app_config.hpp"
#include "auth/authenticator.hpp"
#include "certs/certs_cli.hpp"
#include "command/command_dispatcher.hpp"
#include "command/command_executor.hpp"
#include "dispatch/connection_handler.hpp"
#include "log/stderr_logger.hpp"
#include "net/tcp_server.hpp"
#include "protocol/protocol_codec.hpp"
#include "upload/upload_config.hpp"
#include "upload/upload_dispatcher.hpp"
#include "upload/upload_executor.hpp"
#include "upload/upload_io.hpp"

#include <pthread.h>
#include <signal.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

namespace {

struct SignalControl {
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> exit_thread{false};
};

void log_stderr(actuator::log::Logger* logger, actuator::log::LogLevel level, const std::string& msg) {
    if (logger != nullptr) {
        logger->log(level, msg);
    } else {
        std::fputs((msg + "\n").c_str(), stderr);
    }
}

int fail_config(const actuator::app::ConfigError& err) {
    std::fputs((actuator::app::FormatConfigError(err) + "\n").c_str(), stderr);
    return EXIT_FAILURE;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc >= 2 && std::string_view(argv[1]) == "certs") {
        return actuator::certs::RunCertsCli(argc, argv, stdout, stderr);
    }

    const auto parsed = actuator::app::ParseArgs(argc, argv);
    if (parsed.show_help) {
        std::fputs(actuator::app::UsageText(argv[0]).c_str(), stdout);
        return EXIT_SUCCESS;
    }
    if (!parsed.ok) {
        return fail_config(parsed.error);
    }

    const actuator::app::AppConfig& cfg = parsed.config;

    // 2) Block SIGINT/SIGTERM early; child threads inherit mask.
    sigset_t sigset;
    sigemptyset(&sigset);
    sigaddset(&sigset, SIGINT);
    sigaddset(&sigset, SIGTERM);
    if (::pthread_sigmask(SIG_BLOCK, &sigset, nullptr) != 0) {
        std::fputs("actuator: failed to block signals\n", stderr);
        return EXIT_FAILURE;
    }

    // 3) Logger
    auto logger = std::make_shared<actuator::log::StderrLogger>();
    actuator::log::Logger* logp = logger.get();

    // 4) Validate/resolve upload root
    auto upload_root_real_opt = actuator::upload::ResolveUploadRoot(cfg.upload_root);
    if (!upload_root_real_opt.has_value()) {
        return fail_config({"upload_root", "upload-root must exist and be a directory"});
    }
    const std::string upload_root_real = upload_root_real_opt->string();

    actuator::upload::UploadConfig up_cfg;
    up_cfg.upload_root = *upload_root_real_opt;
    if (auto uerr = actuator::upload::ValidateUploadConfig(up_cfg)) {
        return fail_config({uerr->field, uerr->message});
    }

    // 4.5) Best-effort cleanup of stale F-007 tmp files in upload_root top-level.
    (void)actuator::upload::CleanupStaleUploadTmpFiles(*upload_root_real_opt, logp);

    // 5) TcpServerConfig
    actuator::net::TcpServerConfig srv_cfg;
    srv_cfg.bind_address = cfg.listen_host;
    srv_cfg.port = cfg.port;
    srv_cfg.max_connections = cfg.max_connections;
    srv_cfg.logger = logger;
    if (!cfg.tls_cert_file.empty()) {
        srv_cfg.tls.enabled = true;
        srv_cfg.tls.cert_file = cfg.tls_cert_file;
        srv_cfg.tls.key_file = cfg.tls_key_file;
        srv_cfg.tls.ca_file = cfg.tls_ca_file;
        srv_cfg.tls.client_auth = (cfg.tls_client_auth == "required")
                                      ? actuator::net::TlsClientAuthMode::Required
                                      : actuator::net::TlsClientAuthMode::Off;
    } else {
        log_stderr(logp, actuator::log::LogLevel::Warn,
                   "event=tls_disabled result=warn reason=plaintext_mode code=TLS_NOT_CONFIGURED "
                   "msg=credentials may be exposed; configure --tls-cert and --tls-key");
    }

    // 6) deps
    auto deps = std::make_shared<actuator::dispatch::ConnectionHandlerDeps>();

    // 7) ConnectionHandler
    actuator::dispatch::ConnectionHandlerConfig hcfg;
    hcfg.auth_user = cfg.auth_user;
    hcfg.auth_credential = cfg.auth_credential;
    hcfg.password_auth_enabled = cfg.password_auth_enabled;
    hcfg.logger = logp;
    actuator::dispatch::ConnectionHandler::CreateError ch_err;
    auto handler = actuator::dispatch::ConnectionHandler::Create(hcfg, deps, &ch_err);
    if (!handler.has_value()) {
        // ch_err is non-sensitive by contract
        log_stderr(logp, actuator::log::LogLevel::Error,
                   "event=bootstrap result=fail field=" + ch_err.field + " msg=" + ch_err.message);
        return fail_config({ch_err.field, ch_err.message});
    }
    {
        std::string auth_mode_log = "event=auth_config result=ok password_auth=";
        auth_mode_log += cfg.password_auth_enabled ? "enabled" : "disabled";
        if (!cfg.password_auth_enabled) {
            auth_mode_log += " tls_client_auth=required";
        }
        log_stderr(logp, actuator::log::LogLevel::Info, auth_mode_log);
    }

    // 8) TcpServer
    actuator::net::TcpServer server(srv_cfg, handler->MakeCallbacks());

    // 9) Command executor/dispatcher
    actuator::command::CommandExecConfig cmd_cfg;
    cmd_cfg.allowed_commands = cfg.command_allow;
    cmd_cfg.default_timeout_ms = cfg.command_timeout_ms;
    actuator::command::CommandExecutor cmd_exec(cmd_cfg, logp);  // auto-starts

    const actuator::protocol::ProtocolCodec codec;

    actuator::command::CommandDispatcher cmd_disp(server, cmd_exec, codec, cmd_cfg, logp);

    // 10) Upload executor/dispatcher
    actuator::upload::UploadExecutor up_exec(up_cfg, logp);
    up_exec.start();  // required
    cmd_exec.start(); // defensive idempotent

    actuator::upload::UploadDispatcher up_disp(server, up_exec, codec, up_cfg, upload_root_real, logp);

    // 11) bind deps
    deps->command_dispatcher = &cmd_disp;
    deps->upload_dispatcher = &up_disp;

    // 13/14) signal thread (two-phase protocol); started only after server.start() succeeds (§4.1/§4.3).
    SignalControl ctl;
    std::thread signal_thread;  // not joinable until started; shutdown must check joinable()

    auto shutdown = [&](int rc) -> int {
        server.stop(); // idempotent; called after server.run() returned (or start failed; no run needed)

        // Exit/join signal thread only if it was actually started (start-failure path never starts it).
        if (signal_thread.joinable()) {
            ctl.exit_thread.store(true, std::memory_order_release);
            ::pthread_kill(signal_thread.native_handle(), SIGTERM);
            signal_thread.join();
        }

        cmd_exec.stop();
        up_exec.stop();

        deps->command_dispatcher = nullptr;
        deps->upload_dispatcher = nullptr;
        return rc;
    };

    // start server; on failure no signal thread, no run; still full cleanup
    auto st = server.start();
    if (!st.ok()) {
        log_stderr(logp, actuator::log::LogLevel::Error,
                   "event=bootstrap result=fail stage=server_start msg=" + st.message());
        return shutdown(EXIT_FAILURE);
    }

    signal_thread = std::thread([&ctl, &sigset, &server, logp] {
        while (!ctl.exit_thread.load(std::memory_order_acquire)) {
            int sig = 0;
            const int rc = ::sigwait(&sigset, &sig);
            if (rc != 0) {
                continue;
            }
            if (ctl.exit_thread.load(std::memory_order_acquire)) {
                break;
            }
            if (sig == SIGINT || sig == SIGTERM) {
                if (!ctl.stop_requested.exchange(true, std::memory_order_acq_rel)) {
                    log_stderr(logp, actuator::log::LogLevel::Info,
                               "event=signal result=ok action=stop sig=" + std::to_string(sig));
                    server.stop();
                }
            }
        }
    });

    // 15) run
    st = server.run();
    int rc = EXIT_SUCCESS;
    if (!st.ok()) {
        log_stderr(logp, actuator::log::LogLevel::Error,
                   "event=server_run result=fail msg=" + st.message());
        rc = EXIT_FAILURE;
    }

    return shutdown(rc);
}
