# RustNet

RustNet 是给 [RustLinux](https://github.com/mohui666/RustLinux) 等裸机环境使用的独立 Rust 网络栈。它仅依赖 `core`，不要求堆分配器。设备驱动、系统时钟和进程管理由接入方提供。

```sh
cargo test --locked
cargo check --locked --target x86_64-unknown-none
```

[接口](src/lib.rs) · [MIT 许可](LICENSE)
