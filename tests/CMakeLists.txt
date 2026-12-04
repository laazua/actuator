find_package(Threads REQUIRED)

add_executable(smoke_test
  unit/smoke_test.cpp
)
set_target_properties(smoke_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME smoke_test COMMAND smoke_test)

add_executable(unique_fd_test
  unit/unique_fd_test.cpp
)
target_link_libraries(unique_fd_test PRIVATE actuator_net)
set_target_properties(unique_fd_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME unique_fd_test COMMAND unique_fd_test)

add_executable(tcp_server_config_test
  unit/tcp_server_config_test.cpp
)
target_link_libraries(tcp_server_config_test PRIVATE actuator_net)
set_target_properties(tcp_server_config_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME tcp_server_config_test COMMAND tcp_server_config_test)

add_executable(connection_send_buffer_test
  unit/connection_send_buffer_test.cpp
)
target_link_libraries(connection_send_buffer_test PRIVATE actuator_net Threads::Threads)
set_target_properties(connection_send_buffer_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME connection_send_buffer_test COMMAND connection_send_buffer_test)

add_executable(tcp_server_integration_test
  integration/tcp_server_test.cpp
)
target_link_libraries(tcp_server_integration_test PRIVATE actuator_net Threads::Threads)
set_target_properties(tcp_server_integration_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME tcp_server_integration_test COMMAND tcp_server_integration_test)

add_executable(frame_codec_test
  unit/frame_codec_test.cpp
)
target_link_libraries(frame_codec_test PRIVATE actuator_protocol)
set_target_properties(frame_codec_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME frame_codec_test COMMAND frame_codec_test)

add_executable(tcp_frame_integration_test
  integration/tcp_frame_integration_test.cpp
)
target_link_libraries(tcp_frame_integration_test PRIVATE actuator_protocol actuator_net Threads::Threads)
set_target_properties(tcp_frame_integration_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME tcp_frame_integration_test COMMAND tcp_frame_integration_test)

add_executable(regression_smoke_test
  regression/regression_smoke_test.cpp
)
set_target_properties(regression_smoke_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME regression_smoke_test COMMAND regression_smoke_test)

add_executable(core_end_to_end_regression_test
  regression/core_end_to_end_regression_test.cpp
)
target_link_libraries(core_end_to_end_regression_test PRIVATE
  actuator_dispatch actuator_log actuator_upload actuator_command actuator_auth actuator_protocol actuator_net Threads::Threads)
set_target_properties(core_end_to_end_regression_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME core_end_to_end_regression_test COMMAND core_end_to_end_regression_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(protocol_codec_test
  unit/protocol_codec_test.cpp
)
target_link_libraries(protocol_codec_test PRIVATE actuator_protocol)
set_target_properties(protocol_codec_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME protocol_codec_test COMMAND protocol_codec_test)

add_executable(tcp_protocol_integration_test
  integration/tcp_protocol_integration_test.cpp
)
target_link_libraries(tcp_protocol_integration_test PRIVATE actuator_protocol actuator_net Threads::Threads)
set_target_properties(tcp_protocol_integration_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME tcp_protocol_integration_test COMMAND tcp_protocol_integration_test)

add_executable(auth_test
  unit/auth_test.cpp
)
target_link_libraries(auth_test PRIVATE actuator_auth actuator_protocol)
set_target_properties(auth_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME auth_test COMMAND auth_test)

add_executable(tcp_auth_integration_test
  integration/tcp_auth_integration_test.cpp
)
target_link_libraries(tcp_auth_integration_test PRIVATE actuator_upload actuator_command actuator_auth actuator_protocol actuator_net Threads::Threads)
set_target_properties(tcp_auth_integration_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME tcp_auth_integration_test COMMAND tcp_auth_integration_test)

add_executable(tcp_auth_lockout_integration_test
  integration/tcp_auth_lockout_integration_test.cpp
)
target_link_libraries(tcp_auth_lockout_integration_test PRIVATE
  actuator_dispatch actuator_auth actuator_protocol actuator_net Threads::Threads)
set_target_properties(tcp_auth_lockout_integration_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME tcp_auth_lockout_integration_test COMMAND tcp_auth_lockout_integration_test)

add_executable(command_idempotency_test
  unit/command_idempotency_test.cpp
)
target_link_libraries(command_idempotency_test PRIVATE actuator_command actuator_protocol actuator_common Threads::Threads)
set_target_properties(command_idempotency_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME command_idempotency_test COMMAND command_idempotency_test)

add_executable(command_dispatcher_test
  unit/command_dispatcher_test.cpp
)
target_link_libraries(command_dispatcher_test PRIVATE actuator_command actuator_protocol Threads::Threads)
set_target_properties(command_dispatcher_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME command_dispatcher_test COMMAND command_dispatcher_test)

add_executable(command_runner_test
  unit/command_runner_test.cpp
)
target_link_libraries(command_runner_test PRIVATE actuator_command actuator_protocol Threads::Threads)
set_target_properties(command_runner_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME command_runner_test COMMAND command_runner_test)

add_executable(tcp_server_post_test
  unit/tcp_server_post_test.cpp
)
target_link_libraries(tcp_server_post_test PRIVATE actuator_net Threads::Threads)
set_target_properties(tcp_server_post_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME tcp_server_post_test COMMAND tcp_server_post_test)

add_executable(tcp_command_integration_test
  integration/tcp_command_integration_test.cpp
)
target_link_libraries(tcp_command_integration_test PRIVATE
  actuator_upload actuator_command actuator_auth actuator_protocol actuator_net Threads::Threads)
set_target_properties(tcp_command_integration_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME tcp_command_integration_test COMMAND tcp_command_integration_test)

add_executable(upload_path_test
  unit/upload_path_test.cpp
)
target_link_libraries(upload_path_test PRIVATE actuator_upload actuator_protocol)
set_target_properties(upload_path_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME upload_path_test COMMAND upload_path_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(upload_dispatcher_test
  unit/upload_dispatcher_test.cpp
)
target_link_libraries(upload_dispatcher_test PRIVATE actuator_upload actuator_protocol actuator_net Threads::Threads)
set_target_properties(upload_dispatcher_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME upload_dispatcher_test COMMAND upload_dispatcher_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(upload_tmp_cleanup_test
  unit/upload_tmp_cleanup_test.cpp
)
target_link_libraries(upload_tmp_cleanup_test PRIVATE actuator_upload actuator_net)
set_target_properties(upload_tmp_cleanup_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME upload_tmp_cleanup_test COMMAND upload_tmp_cleanup_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(tcp_upload_integration_test
  integration/tcp_upload_integration_test.cpp
)
target_link_libraries(tcp_upload_integration_test PRIVATE
  actuator_upload actuator_command actuator_auth actuator_protocol actuator_net Threads::Threads)
set_target_properties(tcp_upload_integration_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME tcp_upload_integration_test COMMAND tcp_upload_integration_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(stderr_logger_test unit/stderr_logger_test.cpp)
target_link_libraries(stderr_logger_test PRIVATE actuator_log Threads::Threads)
set_target_properties(stderr_logger_test PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test)
add_test(NAME stderr_logger_test COMMAND stderr_logger_test)

add_executable(protocol_audit_log_test unit/protocol_audit_log_test.cpp)
target_link_libraries(protocol_audit_log_test PRIVATE actuator_log actuator_protocol)
set_target_properties(protocol_audit_log_test PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test)
add_test(NAME protocol_audit_log_test COMMAND protocol_audit_log_test)

add_executable(log_redaction_test unit/log_redaction_test.cpp)
target_link_libraries(log_redaction_test PRIVATE actuator_log actuator_net actuator_protocol actuator_auth actuator_command actuator_upload Threads::Threads)
set_target_properties(log_redaction_test PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test)
add_test(NAME log_redaction_test COMMAND log_redaction_test)

add_executable(tcp_audit_log_integration_test integration/tcp_audit_log_integration_test.cpp)
target_link_libraries(tcp_audit_log_integration_test PRIVATE
  actuator_dispatch actuator_log actuator_upload actuator_command actuator_auth actuator_protocol actuator_net Threads::Threads)
set_target_properties(tcp_audit_log_integration_test PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test)
add_test(NAME tcp_audit_log_integration_test COMMAND tcp_audit_log_integration_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(connection_handler_unit_test
  unit/connection_handler_test.cpp
)
target_link_libraries(connection_handler_unit_test PRIVATE actuator_dispatch Threads::Threads)
set_target_properties(connection_handler_unit_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME connection_handler_unit_test COMMAND connection_handler_unit_test)

add_executable(app_config_unit_test
  unit/app_config_test.cpp
)
target_link_libraries(app_config_unit_test PRIVATE actuator_app)
set_target_properties(app_config_unit_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME app_config_unit_test COMMAND app_config_unit_test)

add_executable(app_smoke_integration_test
  integration/app_smoke_integration_test.cpp
)
target_link_libraries(app_smoke_integration_test PRIVATE
  actuator_app actuator_dispatch actuator_log actuator_command actuator_upload
  actuator_auth actuator_protocol actuator_net Threads::Threads)
set_target_properties(app_smoke_integration_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME app_smoke_integration_test COMMAND app_smoke_integration_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(certs_generate_test
  unit/certs_generate_test.cpp
)
target_link_libraries(certs_generate_test PRIVATE actuator_certs OpenSSL::SSL OpenSSL::Crypto)
set_target_properties(certs_generate_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME certs_generate_test COMMAND certs_generate_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(certs_mtls_integration_test
  integration/certs_mtls_integration_test.cpp
)
target_link_libraries(certs_mtls_integration_test PRIVATE
  actuator_certs actuator_dispatch actuator_log actuator_upload actuator_command
  actuator_auth actuator_protocol actuator_net actuator_tls Threads::Threads OpenSSL::SSL OpenSSL::Crypto)
set_target_properties(certs_mtls_integration_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)
add_test(NAME certs_mtls_integration_test COMMAND certs_mtls_integration_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})


add_executable(tls_config_test
  unit/tls_config_test.cpp
)
target_link_libraries(tls_config_test PRIVATE actuator_app actuator_tls OpenSSL::SSL OpenSSL::Crypto)
target_compile_definitions(tls_config_test PRIVATE ACTUATOR_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
set_target_properties(tls_config_test PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test)
add_test(NAME tls_config_test COMMAND tls_config_test)

add_executable(tls_session_test
  unit/tls_session_test.cpp
)
target_link_libraries(tls_session_test PRIVATE actuator_tls OpenSSL::SSL OpenSSL::Crypto)
target_compile_definitions(tls_session_test PRIVATE ACTUATOR_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
set_target_properties(tls_session_test PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test)
add_test(NAME tls_session_test COMMAND tls_session_test)

add_executable(tcp_tls_integration_test
  integration/tcp_tls_integration_test.cpp
)
target_link_libraries(tcp_tls_integration_test PRIVATE
  actuator_dispatch actuator_log actuator_upload actuator_command actuator_auth actuator_protocol actuator_net actuator_tls
  Threads::Threads OpenSSL::SSL OpenSSL::Crypto)
target_compile_definitions(tcp_tls_integration_test PRIVATE ACTUATOR_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
set_target_properties(tcp_tls_integration_test PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test)
add_test(NAME tcp_tls_integration_test COMMAND tcp_tls_integration_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(tcp_mtls_integration_test
  integration/tcp_mtls_integration_test.cpp
)
target_link_libraries(tcp_mtls_integration_test PRIVATE
  actuator_dispatch actuator_log actuator_upload actuator_command actuator_auth actuator_protocol actuator_net actuator_tls
  Threads::Threads OpenSSL::SSL OpenSSL::Crypto)
target_compile_definitions(tcp_mtls_integration_test PRIVATE ACTUATOR_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
set_target_properties(tcp_mtls_integration_test PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test)
add_test(NAME tcp_mtls_integration_test COMMAND tcp_mtls_integration_test WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

# F-010: regression suite labels (all existing + core e2e)
set_tests_properties(
  smoke_test
  unique_fd_test
  tcp_server_config_test
  connection_send_buffer_test
  tcp_server_integration_test
  frame_codec_test
  tcp_frame_integration_test
  regression_smoke_test
  core_end_to_end_regression_test
  protocol_codec_test
  tcp_protocol_integration_test
  auth_test
  tcp_auth_integration_test
  tcp_auth_lockout_integration_test
  command_idempotency_test
  command_dispatcher_test
  command_runner_test
  tcp_server_post_test
  tcp_command_integration_test
  upload_path_test
  upload_dispatcher_test
  upload_tmp_cleanup_test
  tcp_upload_integration_test
  stderr_logger_test
  protocol_audit_log_test
  log_redaction_test
  tcp_audit_log_integration_test
  connection_handler_unit_test
  app_config_unit_test
  app_smoke_integration_test
  tls_config_test
  tls_session_test
  tcp_tls_integration_test
  tcp_mtls_integration_test
  certs_generate_test
  certs_mtls_integration_test
  PROPERTIES LABELS "regression"
)

add_custom_target(regression
  DEPENDS
    smoke_test
    unique_fd_test
    tcp_server_config_test
    connection_send_buffer_test
    tcp_server_integration_test
    frame_codec_test
    tcp_frame_integration_test
    regression_smoke_test
    core_end_to_end_regression_test
    protocol_codec_test
    tcp_protocol_integration_test
    auth_test
    tcp_auth_integration_test
    tcp_auth_lockout_integration_test
    command_idempotency_test
    command_dispatcher_test
    command_runner_test
    tcp_server_post_test
    tcp_command_integration_test
    upload_path_test
    upload_dispatcher_test
    upload_tmp_cleanup_test
    tcp_upload_integration_test
    stderr_logger_test
    protocol_audit_log_test
    log_redaction_test
    tcp_audit_log_integration_test
    connection_handler_unit_test
    app_config_unit_test
    app_smoke_integration_test
    tls_config_test
    tls_session_test
    tcp_tls_integration_test
    tcp_mtls_integration_test
    certs_generate_test
    certs_mtls_integration_test
  COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/../regression
  COMMAND ${CMAKE_CTEST_COMMAND} --test-dir ${CMAKE_BINARY_DIR} -L regression --output-on-failure --output-log ${CMAKE_BINARY_DIR}/../regression/ctest-regression.log
  USES_TERMINAL
  VERBATIM
)
