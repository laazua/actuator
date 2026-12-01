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

# 运行烟雾测试
ctest --test-dir target/build --output-on-failure

# 运行可执行文件
./target/build/bin/actuator
```

> 测试可执行产物输出到 `target/build/test/`，CTest 通过 `ctest --test-dir target/build --output-on-failure` 运行。
