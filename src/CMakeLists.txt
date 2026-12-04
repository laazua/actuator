find_package(OpenSSL REQUIRED COMPONENTS SSL Crypto)

add_library(actuator_tls
  net/tls_context.cpp
  net/tls_session.cpp
)
target_include_directories(actuator_tls PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator_tls PUBLIC cxx_std_20)
target_link_libraries(actuator_tls PUBLIC OpenSSL::SSL OpenSSL::Crypto)

add_library(actuator_net
  net/connection.cpp
  net/tcp_server.cpp
)

target_include_directories(actuator_net PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator_net PUBLIC cxx_std_20)
target_link_libraries(actuator_net PUBLIC actuator_tls)

add_library(actuator_certs
  certs/certs_cli.cpp
  certs/cert_generator.cpp
  certs/cert_files.cpp
)
target_include_directories(actuator_certs PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator_certs PUBLIC cxx_std_20)
target_link_libraries(actuator_certs PUBLIC OpenSSL::Crypto OpenSSL::SSL)

add_library(actuator_log
  log/stderr_logger.cpp
)

target_include_directories(actuator_log PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator_log PUBLIC cxx_std_20)
target_link_libraries(actuator_log PUBLIC Threads::Threads)

add_library(actuator_protocol
  protocol/frame_codec.cpp
  protocol/protocol_codec.cpp
)

target_include_directories(actuator_protocol PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator_protocol PUBLIC cxx_std_20)
target_link_libraries(actuator_protocol PUBLIC actuator_json)

add_library(actuator_auth
  auth/authenticator.cpp
  auth/auth_gate.cpp
)

target_include_directories(actuator_auth PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator_auth PUBLIC cxx_std_20)
target_link_libraries(actuator_auth PUBLIC actuator_protocol)

find_package(Threads REQUIRED)

add_library(actuator_common
  common/sha256.cpp
)

target_include_directories(actuator_common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator_common PUBLIC cxx_std_20)

add_library(actuator_command
  command/command_runner.cpp
  command/command_executor.cpp
  command/command_dispatcher.cpp
  command/command_idempotency.cpp
)

target_include_directories(actuator_command PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator_command PUBLIC cxx_std_20)
target_link_libraries(actuator_command PUBLIC actuator_protocol actuator_net actuator_common Threads::Threads)

add_library(actuator_upload
  upload/base64.cpp
  upload/upload_config.cpp
  upload/upload_path.cpp
  upload/upload_io.cpp
  upload/upload_executor.cpp
  upload/upload_dispatcher.cpp
)

target_include_directories(actuator_upload PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator_upload PUBLIC cxx_std_20)
target_link_libraries(actuator_upload PUBLIC actuator_protocol actuator_net actuator_common Threads::Threads)

add_library(actuator_dispatch
  dispatch/connection_handler.cpp
)

target_include_directories(actuator_dispatch PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator_dispatch PUBLIC cxx_std_20)
target_link_libraries(actuator_dispatch PUBLIC
  actuator_auth
  actuator_command
  actuator_upload
  actuator_protocol
  actuator_net
)

add_library(actuator_app
  app/app_config.cpp
)

target_include_directories(actuator_app PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator_app PUBLIC cxx_std_20)

add_executable(actuator
  main.cpp
)

target_link_libraries(actuator PRIVATE
  actuator_app
  actuator_certs
  actuator_dispatch
  actuator_log
  actuator_command
  actuator_upload
  actuator_auth
  actuator_protocol
  actuator_net
  Threads::Threads
)
target_include_directories(actuator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(actuator PRIVATE cxx_std_20)
