# actuator

## [初始化项目](docs/actuator-init.md)

## 构建与测试

```bash
# 配置（Release，默认）
cmake -S . -B target/build

# 配置 Debug
cmake -S . -B target/build -DCMAKE_BUILD_TYPE=Debug

# 构建
cmake --build target/build -j

# 运行全量测试
ctest --test-dir target/build --output-on-failure

# 一键回归（CTest label）
ctest --test-dir target/build -L regression --output-on-failure

# 一键回归（CMake target，含依赖构建+日志目录创建+回归执行）
cmake --build target/build --target regression

# 运行可执行文件
./target/build/bin/actuator
```

> 测试可执行产物输出到 `target/build/test/`。全量与回归均通过 `ctest --test-dir target/build --output-on-failure` / `-L regression` 运行。`regression` CMake target 会创建 `target/regression/` 并输出回归日志 `target/regression/ctest-regression.log`；CTest 默认日志位于 `target/build/Testing/Temporary/LastTest.log`。
