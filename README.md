# RustNet

RustNet 是面向 64 位裸机的 Rust 网络栈。[RustLinux](https://github.com/mohui666/RustLinux) 提供网卡和时钟，RustNet 处理以太网帧、协议状态和套接字队列。库只依赖 `core`，不访问端口，不创建线程，不需要堆分配器。

## 接入

实现 [Device](src/lib.rs) 的收发方法。收包时给出从目的 MAC 开始、不含帧校验序列的完整数据。发送队列暂时满时返回 `false`。将毫秒单调时钟传给 `Stack::poll`，即使没有输入也应定期调用它来驱动重传和超时。

```rust
use rustnet::{Config, Device, Endpoint, Ip, Protocol, Stack};

struct Offline;
impl Device for Offline {
    fn receive(&mut self, _: &mut [u8]) -> Option<usize> { None }
    fn transmit(&mut self, _: &[u8]) -> bool { false }
}

fn main() -> rustnet::Result<()> {
    let mut stack = Stack::<4>::new(Config::OFFLINE, 7);
    let rx = stack.socket(Protocol::Udp)?;
    let tx = stack.socket(Protocol::Udp)?;
    let dst = stack.bind(rx, Endpoint::new(Ip::LOCALHOST, 8080))?;
    stack.send(tx, Some(dst), b"hello")?;
    stack.poll(&mut Offline, 0);
    let mut bytes = [0; 32];
    let (len, source) = stack.recv(rx, &mut bytes, rustnet::Receive::Consume)?;
    assert_eq!(&bytes[..len], b"hello");
    assert_eq!(source.ip, Ip::LOCALHOST);
    Ok(())
}
```

`Stack<N>` 为监听端、半连接和已连接套接字共预留 N 个槽。句柄带代次，释放后的旧句柄不能操作复用的槽。TCP 主动连接先返回 `InProgress`，轮询后检查 `ready` 和 `take_error`。读写遇到 `WouldBlock` 时由调用方决定如何等待。流式发送可能只接收一部分数据，调用者应继续提交剩余字节。Unix 域套接字使用单独的 [Local](src/local.rs)，路径解释留给操作系统。

## 实现范围

| 路径 | 现在能做什么 |
| --- | --- |
| [以太网与 ARP](src/link.rs) | 静态地址、直连子网、默认网关、邻居缓存、等待地址解析的帧队列、回环与广播 |
| [IPv4](src/inet.rs) | 报头长度与校验和检查、乱序分片重组、重叠片拒绝、ICMP 回显和端口不可达 |
| [UDP](src/wire.rs) | 伪首部校验、按地址和端口分发、保留报文边界、零长度报文、窥读 |
| [TCP](src/tcp.rs) | 主动和被动打开、监听队列、MSS、序号回绕、接收窗口、超时重传、复位、半关闭和延迟回收 |
| [本地通信](src/local.rs) | 流和数据报、具名监听、匿名套接字对、阻塞就绪判断 |

面向单网卡教学系统。IP MTU 为 1500 字节，接收重组后的 IP 包也受此上限约束，不做出站分片。TCP 每条连接同时只保留一个待确认数据段，乱序数据依赖重传，不实现完整拥塞控制、SACK 或窗口缩放。使用固定容量的缓存和简化的计时器。未实现 IPv6、动态路由或 DHCP。

## 验证

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo check --locked --target x86_64-unknown-none
```

[网络测试](tests/network.rs) 用两套独立协议栈和内存网卡交换完整帧，可以主动丢掉数据或确认包。[本地通信测试](tests/local.rs) 检查半关闭、消息边界及资源耗尽。真实网卡驱动和跨 QEMU 的互通测试在 RustLinux 仓库中维护。

[MIT 许可](LICENSE)
