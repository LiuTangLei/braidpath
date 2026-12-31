# BraidPath

[下载](https://github.com/LiuTangLei/braidpath/releases/tag/v1.1.2) · [版本说明](docs/release-1.1.2.md) · [English](README.md) · [运行指南](docs/runtime.md) · [WebTransport](docs/webtransport.md) · [传输设计](docs/architecture.md) · [测试方法](docs/validation.md)

BraidPath 把本地应用的 TCP 和 UDP 流量，通过一条或多条加密路径送往指定出口。支持固定目标转发、本地 SOCKS5 / HTTP CONNECT、多个网卡和多个中继。即使走多条路径，一条应用 TCP 连接也只对应出口的一条目标连接。

当前稳定版为 [1.1.2](docs/release-1.1.2.md)。本分支的 [1.1.3 候选版](docs/release-1.1.3.md)可从源码独立试用。下面的安装命令使用稳定版。

## 安装与自检

第一次用，先装普通版。它包含客户端、独立服务端和 Mesh，能直接连接 WebTransport 网关。以下命令在空的下载目录中执行，自动选平台并校验程序，无需编译或管理员权限。新装不注册自启动，也不修改系统代理。升级时请用原安装目录。

**Linux、macOS、FreeBSD**

```sh
bp="$HOME/.local/braidpath-1.1"
curl -fsSL https://github.com/LiuTangLei/braidpath/releases/download/v1.1.2/install.sh -o install.sh &&
  (sha256sum install.sh || shasum -a 256 install.sh || sha256 -q install.sh) 2>/dev/null |
    grep "^854b6b6191a6bef4882b433183c0c1c8e0589e202c22eb536f25fcab00cb1388" &&
  sh install.sh --version v1.1.2 --prefix "$bp" &&
  "$bp/bin/braidpath" self-test
```

**Windows PowerShell**

```powershell
$bp = "$env:LOCALAPPDATA\BraidPath-1.1"
Invoke-WebRequest -UseBasicParsing https://github.com/LiuTangLei/braidpath/releases/download/v1.1.2/install.ps1 -OutFile install.ps1 -ErrorAction Stop
if ((Get-FileHash .\install.ps1).Hash -ne 'ead4d4c5a5b5d61ca5ad62f62679fa2f4b1e04f5d513ed27803cd1c25504822b') { throw 'Check install.ps1' }
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Version v1.1.2 -InstallDir $bp
if ($LASTEXITCODE -eq 0) { & "$bp\braidpath.exe" self-test }
```

看到 WebTransport、TCP 和 UDP 三行 `OK` 即表示本机隧道已完成双向收发。自检使用临时凭据和随机回环端口，完成即退出。想试用代理，依次在两个终端执行新装时打印的 `Start` 和 `In another terminal` 命令，再把应用代理设为 `127.0.0.1:11080`。

[核对脚本与离线安装](docs/runtime.md#构建与安装) · [升级与卸载](docs/runtime.md#升级与卸载) · [从 1.0.1 迁移](docs/runtime.md#从-101-迁移与回退)

## 可选组件

Linux amd64、Linux arm64 和 macOS arm64 上，在前面的 Unix 终端里按需选择。第一条安装网关 `braidpath-caddy`，保留系统里的 `caddy`。第二条安装握手版客户端 `braidpath-chromium`。两者可共存，客户端和网关请使用相同版本。

```sh
sh install.sh --version v1.1.2 --prefix "$bp" --component caddy
sh install.sh --version v1.1.2 --prefix "$bp" --component chromium
```

[用本地站点试用 WebTransport](docs/webtransport.md)

[Caddy 模块](h3/README.md)给指定站点增加 WebTransport 入口。Caddy 托管网站并为每条路径完成一次 QUIC/TLS 握手。Go 和 Rust 在同一进程中交接数据，直接复制不超过 4 KiB 的帧，共享更大帧的正文。运行 `make -C h3` 后，网关只需部署一个 `caddy` 可执行文件。构建固定了 Caddy 的实验性 WebTransport 接口版本，另含可单独启用的 NaiveProxy 模块。

[Chrome 握手版](chromium/README.md)使用 Chromium 固定版本的 BoringSSL。运行 `braidpath-chromium client --webtransport` 即可，客户端只需一个可执行文件，无需安装或启动浏览器。Quinn 负责 QUIC 传输，HTTP/3 和 WebTransport 在 Rust 进程内运行。

## 传输模式

| 模式 | 适合的业务 | 发送策略 |
| --- | --- | --- |
| 默认 | 日常应用、文件传输、网页、视频 | 按交付速率和排队变化调速，多条 TCP 连接共享每条路径的发送额度，优先发送小请求和补齐缺口。固定 UDP 自适应纠错，普通 SOCKS5 UDP 按目标有序交付。 |
| 游戏 | 实时游戏、语音、小包交互 | 去程和回程独立选路，UDP 原包立即发送，优先利用独立入口同时发送副本。按丢包情况分时追加保护，提交前丢弃过期任务。限制 TCP 在途量，优先降低交互等待。 |

TCP 和 UDP 各自使用独立的 QUIC 连接，仍共享配置的限速。多路径的实际收益取决于线路是否独立、瓶颈带宽、传播时延与设备负载。

只有一个直达入口时，程序也可利用空余路径名额，为交互请求保留独立队列。多个套接字仍可能经过同一个物理瓶颈。副本和纠错会消耗额外流量。设置 `--paths 1` 可让每个出口的每种模式、每类业务只保留一条连接。

### 使用两张网卡

在 Linux 或 macOS 的 `braidpath client` 命令中，为每张网卡加一个 `--interface`，例如 `--interface en0 --interface en1 --paths 2`。请按实际设备名填写。用 `--stats-file` 查看不同 `uplink` 的收发计数，再对照每条单线的速度。两张网卡可能共用同一条宽带。[设备选择](docs/runtime.md#多网卡限速与诊断) · [单条 TCP 验证](docs/validation.md#单条-tcp-连接的跨机聚合)

## 从源码构建

普通版需要 Rust 1.91 或更新版本和对应平台的 C 编译工具链。

```sh
cargo build --release --locked
./target/release/braidpath self-test
```

在 1.1.3 候选版中，执行 `./target/release/braidpath local-proxy --port 0`，把打印的地址填入一个应用的 SOCKS5 或 HTTP CONNECT 设置即可试用。本机同时充当出口，按 Ctrl+C 停止。[详细用法](docs/release-1.1.3.md#独立试用)

[运行指南](docs/runtime.md)包含独立服务端、节点加入、选出口、固定转发、限速和状态查询。[测试方法](docs/validation.md)说明如何验证丢包、延迟、有效吞吐和断路恢复。
