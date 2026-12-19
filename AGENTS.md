# RustNet

- 保持库独立。协议、队列和连接状态只依赖 core。硬件访问、时钟源、文件描述符、系统调用和进程等待归接入方。
- 库代码禁止 unsafe、外部依赖、堆分配和全局可变状态。线上的整数按网络字节序读写。先检查长度、边界和校验和。
- 改动连接状态机时保留成对网卡、丢包、超时、重传、半关闭和陈旧句柄用例。只在测试或示例中用 std。
- 提交前运行 cargo fmt --all -- --check、cargo clippy --locked --all-targets -- -D warnings、cargo test --locked 和 cargo check --locked --target x86_64-unknown-none。
- RustLinux 在自己的 Cargo.toml 与 Cargo.lock 锁定经验证的提交。不要复制本库代码或写入机器绝对路径。
