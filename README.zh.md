# BraidPath 1.1.0

[Caddy 模块](h3/README.md)给指定站点增加 WebTransport 入口。Caddy 托管网站并为每条路径完成一次 QUIC/TLS 握手。Go 和 Rust 在同一进程中交接数据，直接复制不超过 4 KiB 的帧，共享更大帧的正文。运行 `make -C h3` 后，网关只需部署一个 `caddy` 可执行文件。构建固定了 Caddy 的实验性 WebTransport 接口版本，另含可单独启用的 NaiveProxy 模块。

[Chrome 握手版](chromium/README.md)使用 Chromium 固定版本的 BoringSSL。运行 `braidpath-chromium client --webtransport` 即可，客户端只需一个可执行文件，无需安装或启动浏览器。Quinn 负责 QUIC 传输，HTTP/3 和 WebTransport 在 Rust 进程内运行。

[1.1.0 版本说明](docs/release-1.1.0.md) · [WebTransport 快速开始](docs/webtransport.md) · [English](README.md) · [运行指南](docs/runtime.md) · [传输设计](docs/architecture.md) · [测试方法](docs/validation.md)

BraidPath 把本地应用的 TCP 和 UDP 流量，通过一条或多条加密路径送往指定出口。支持固定目标转发、本地 SOCKS5 / HTTP CONNECT、多个网卡和多个中继。即使走多条路径，一条应用 TCP 连接也只对应出口的一条目标连接。

[上一版 1.0.1](https://github.com/LiuTangLei/braidpath/releases/tag/v1.0.1) 使用原生 QUIC。短时延 WebTransport 路径上的默认 TCP 模式会按实际收包速率调整下载窗口。小请求可以同时走可靠流和数据报，接收端只交付一次。客户端、网关和 Mesh 成员应使用相同的 1.1 构建。并行运行时分别使用独立的程序目录、状态目录和端口。

| 模式 | 适合的业务 | 发送策略 |
| --- | --- | --- |
| 默认 | 日常应用、文件传输、网页、视频 | 按交付速率和排队变化调速，多条 TCP 连接共享每条路径的发送额度，优先发送小请求和补齐缺口。固定 UDP 自适应纠错，普通 SOCKS5 UDP 按目标有序交付。 |
| 游戏 | 实时游戏、语音、小包交互 | 去程和回程独立选路，UDP 原包立即发送，优先利用独立入口同时发送副本。按丢包情况分时追加保护，提交前丢弃过期任务。限制 TCP 在途量，优先降低交互等待。 |

TCP 和 UDP 各自使用独立的 QUIC 连接，仍共享配置的限速。多路径的实际收益取决于线路是否独立、瓶颈带宽、传播时延与设备负载。

只有一个直达入口时，程序也可利用空余路径名额，为交互请求保留独立队列。多个套接字仍可能经过同一个物理瓶颈。副本和纠错会消耗额外流量。设置 `--paths 1` 可让每个出口的每种模式、每类业务只保留一条连接。

## 快速启动

构建需要 Rust 1.91 或更新版本和对应平台的 C 编译工具链。

```sh
cargo build --release --locked
./target/release/braidpath --version
```

第一个终端启动本地出口，首次运行会生成集群密钥和客户端凭据。代理默认只允许访问公网单播目标。

```sh
./target/release/braidpath mesh-server --dir local/node-a --id a \
  --listen 127.0.0.1:7443 --advertise 127.0.0.1:7443 --proxy
```

第二个终端启动双模式客户端。普通端口为 1080，游戏端口为 1090，均仅监听本机。需要 UDP 的应用请选择 SOCKS5。

```sh
./target/release/braidpath proxy-client --connect 127.0.0.1:7443 \
  --connection-key local/node-a/client-key.json --dir local/client \
  --exit a --game-exit a --stats-file local/client.json
```

[运行指南](docs/runtime.md)包含独立服务端、节点加入、选出口、固定转发、限速和状态查询。[测试方法](docs/validation.md)说明如何验证丢包、延迟、有效吞吐和断路恢复。
