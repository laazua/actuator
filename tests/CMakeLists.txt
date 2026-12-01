add_executable(smoke_test
  unit/smoke_test.cpp
)

set_target_properties(smoke_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/test
)

add_test(NAME smoke_test COMMAND smoke_test)
