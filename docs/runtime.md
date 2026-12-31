# BraidPath 1.1 运行指南

[首页安装命令](../README.zh.md#安装与自检) · [网关与握手版客户端](webtransport.md) · [Caddy 站点配置](../h3/README.md)

## 构建与安装

直接下载 [install.sh](https://github.com/LiuTangLei/braidpath/releases/download/v1.1.2/install.sh) 或 [install.ps1](https://github.com/LiuTangLei/braidpath/releases/download/v1.1.2/install.ps1)。建议在空目录中保留对应脚本，便于之后检查、升级或卸载。可以先与同版 [SHA256SUMS](https://github.com/LiuTangLei/braidpath/releases/download/v1.1.2/SHA256SUMS) 对比脚本摘要。Linux 使用 `sha256sum install.sh`，macOS 使用 `shasum -a 256 install.sh`，FreeBSD 使用 `sha256 -q install.sh`，Windows 使用 `Get-FileHash .\install.ps1`。脚本会另外核对下载的程序或压缩包。

| 用途 | 脚本选项 | 程序 |
| --- | --- | --- |
| 连接已有入口、独立服务端、Mesh | 默认 | `braidpath` 或 `braidpath.exe` |
| 启用 WebTransport 的 Caddy 站点 | `--component caddy` | `braidpath-caddy` |
| 使用 Chromium 的 TLS 握手 | `--component chromium` | `braidpath-chromium` |

[普通版平台](../scripts/release-targets.json)包括 Linux、macOS、FreeBSD 和 Windows。后两种组件需要 Linux amd64、Linux arm64 或 macOS arm64，并用 `tar` 解包。Windows、Intel Mac 和 FreeBSD 的普通版也能使用 `client --webtransport`。

### 安装普通版

Linux、macOS 和 FreeBSD 在下载脚本的目录执行。指定版本可跳过 GitHub 最新版本查询。省略 `--prefix` 时，普通用户的程序在 `$HOME/.local/bin`，Linux 和 FreeBSD 的 root 用户在 `/usr/local/bin`。

```sh
bp="$HOME/.local/braidpath-1.1"
sh install.sh --version v1.1.2 --prefix "$bp"
export PATH="$bp/bin:$PATH"
braidpath self-test
```

Windows PowerShell 在下载目录执行。省略 `-InstallDir` 时目录为 `$env:LOCALAPPDATA\BraidPath`。如需把命令加入用户 PATH，在首次安装或升级时加 `-AddToPath`。直接调用 `.\install.ps1` 时，修改对当前 PowerShell 也生效。单独启动 `powershell.exe` 执行脚本时，原终端请用完整路径或新开一个终端。

```powershell
$bp = "$env:LOCALAPPDATA\BraidPath-1.1"
.\install.ps1 -Version v1.1.2 -InstallDir $bp
& "$bp\braidpath.exe" self-test
```

自检在本机临时建立两条经过认证的 WebTransport 连接，分别验证 TCP 和 UDP 的请求及回复。三项显示 `OK` 后程序退出。不需要外网、已有节点或系统证书变更。远端连通性需再用 `nodes`、`mesh-status` 或实际转发验证。

### 第一次使用代理

全新安装的普通版在 Unix 生成 `$bp/etc/braidpath/args`，在 Windows 生成 `$bp\args.json`。示例只监听回环地址。在第一个终端执行安装器给出的 `Start` 命令创建本地节点，等到输出 `listening on 127.0.0.1:4433`。在第二个终端执行 `In another terminal` 后的命令。将应用的 SOCKS5 或 HTTP CONNECT 代理设为 `127.0.0.1:11080`，结束后在两个终端分别按 Ctrl+C。若端口被占用，可更改命令中 `--socks5` 指定的本地端口。节点端口变更时同步修改 `--listen`、`--advertise` 和客户端的 `--connect`。

已有集群的客户端直接使用下方[组网与出口](#组网与出口)给出的 `proxy-client` 示例。使用远端提供的客户端凭据和可达地址，可以跳过本地示例。

### 离线安装与服务

- `sh install.sh --version v1.1.2 --print-target` 或 `.\install.ps1 -PrintTarget` 显示应下载的文件名。以 `--dry-run` 或 `-DryRun` 查看安装位置。Unix 扩展组件的检查、安装及卸载都使用对应的 `--component`。
- 下载相应的程序或原名压缩包和校验表，传到目标机。用 `--local 文件 --sha256 摘要` 或 `-Local 文件 -Sha256 摘要` 替换版本选项。摘要取自对应发行版。省略摘要只适用于自己构建或已经核实的本地文件。
- 新装默认不注册服务。Unix 普通版需要服务时，在首次安装显式指定 `--service systemd`、`openrc`、`procd`、`rc` 或 `launchd`。系统服务需 root，launchd 以当前登录用户运行。省略自定义目录时可用 `--service auto` 自动选择。Windows 使用 `-StartupTask` 注册登录任务。安装器不会立即启动或重启服务。登录项会在下次登录时生效。
- 由服务管理器启动的实例请按安装器给出的实际配置路径设置。Unix 每行一个参数，Windows 使用 JSON 字符串数组。不要把命令和参数都写在同一行。系统服务的配置与状态位置可能不同于上面的手动示例。

### 从源码构建

需要 Rust 1.91 或更新版本和本地 C 工具链。在仓库根目录运行。

```sh
cargo build --release --locked
sh install.sh --local ./target/release/braidpath --prefix "$HOME/.local/braidpath-1.1"
```

Windows 使用 `.\install.ps1 -Local .\target\release\braidpath.exe -InstallDir "$env:LOCALAPPDATA\BraidPath-1.1"`。

## 升级与卸载

从 1.1.0 或 1.1.1 升级时，使用 **1.1.2 的安装脚本**，沿用原安装目录、组件和服务管理器。Unix 默认读取原有安装记录。脚本保留配置、密钥和状态。若仍是 1.1.0 生成的 `CHANGE_ME` 模板，启动前先填入真实 IP 并检查监听范围。手动复制的程序请单独管理或指定新的目录，安装器会拒绝接管。使用同版客户端、网关与 Mesh 成员。

Linux、macOS 和 FreeBSD 示例。按需执行每条命令。若首次安装没用 `--prefix`，后续也省略它。

```sh
bp="$HOME/.local/braidpath-1.1"
sh install.sh --prefix "$bp" --check
sh install.sh --prefix "$bp" --version v1.1.2
"$bp/bin/braidpath" self-test
```

Windows PowerShell 先关闭该目录正在运行的程序，再执行升级。

```powershell
$bp = "$env:LOCALAPPDATA\BraidPath-1.1"
.\install.ps1 -InstallDir $bp -Check
.\install.ps1 -InstallDir $bp -Version v1.1.2
& "$bp\braidpath.exe" self-test
```

Unix 上已在运行的进程在手动重启后才会使用新程序。使用 systemd 时，先安排好会中断连接的重启时间，再执行 `systemctl restart braidpath.service`，用 `systemctl status braidpath.service` 核对新的主进程。对正在运行的服务，`enable --now` 不会切换程序。按需用 `--version v1.1.1` 或 `-Version v1.1.1` 重新安装上一个补丁版本。回退前若使用了新选项，请先检查旧程序的帮助。1.1.0 未提供 `self-test`。

卸载前先停止手动运行的进程。Unix 使用 `sh install.sh --prefix "$bp" --remove`，Windows 使用 `.\install.ps1 -InstallDir $bp -Remove`。Unix 卸载扩展时加上原 `--component` 选项。卸载会移除对应程序及受管的启动入口，配置、密钥、令牌和状态仍保留在磁盘。

## 从 1.0.1 迁移与回退

1. 保留旧服务和配置。为新程序单独设置目录、端口、凭据与状态。1.1 的 Mesh 使用 WebTransport，同一组的成员和客户端应使用同一构建。新建独立集群并核对节点和出口，避免在旧集群中逐台混装。
2. 先在独立端口验证固定转发、代理或组网。在 Caddy 上同时检查普通网站、证书名称和 UDP 可达性，确认用错误凭据无法建立代理。替换已有 Caddy 前检查 `caddy list-modules`，确保当前站点所需的其他模块都已编入。保留原程序、配置与证书存储。
3. 把新连接切到 1.1，让旧连接自然结束。需要回退时将应用入口指回原服务。已建立的 TCP 和 SOCKS 控制连接需要重连，不能跨进程迁移。

所有密钥、拓扑、状态输出、抓取结果和运行记录都应存放在不会提交的私有目录中，仓库内使用 `local/`。

## 快速验证固定 UDP 转发

以下例子使用同机回环地址。先创建独立凭据。在其他机器部署时只向客户端安全分发 `cert.pem` 和 `token`，保留私钥 `key.pem` 在服务端。证书中的名称应匹配客户端传入的服务名称。

```sh
braidpath init --dir local/identity --name localhost
```

分别在不同终端运行以下三个长驻命令。第一条启动用于测试的 UDP 回显，第二条只允许访问这个固定目标，第三条暴露客户端端口。

```sh
braidpath echo --listen 127.0.0.1:9000

braidpath server --listen 127.0.0.1:7443 \
  --cert local/identity/cert.pem --key local/identity/key.pem \
  --token-file local/identity/token --target 127.0.0.1:9000

braidpath client --listen 127.0.0.1:7000 --entrance 127.0.0.1:7443 \
  --server-name localhost --ca local/identity/cert.pem \
  --token-file local/identity/token --stats-file local/client.json
```

等状态文件显示 UDP 路径已连接后执行。公开 HTTP/3 页只证明证书和页面可达，实际转发使用第二条检查。

```sh
braidpath get --entrance 127.0.0.1:7443 --server-name localhost --ca local/identity/cert.pem
braidpath probe --target 127.0.0.1:7000 --count 200 --size 128 --pps 100 \
  --deadline-ms 50 --result-file local/echo.json --samples-file local/echo-samples.json
```

- 游戏入口在 `client` 或 `mesh-client` 加 `--game-mode`。默认启用自动控制，无需选择拥塞、调度或纠错参数。
- 固定 TCP 在服务端用 `--tcp-target 127.0.0.1:8443`，客户端用 `--tcp-listen 127.0.0.1:9443`，可与 UDP 同时运行或单独使用。固定目标由服务端指定。保护所有本地入口，避免让未经授权的其他设备接入。
- 在服务端加 `--proxy` 可启用按地址访问。独立客户端加 `--proxy-listen 127.0.0.1:1080`，同一端口接收 SOCKS5 和 HTTP CONNECT。
- 可另启 `braidpath relay --listen 127.0.0.1:7444 --target 127.0.0.1:7443 --allow-source 127.0.0.1`。客户端重复指定 `--entrance`，包括直达地址和中继地址。中继只向单一固定目标转发密文。限制来源地址并在主机上配置访问控制。

## 组网与出口

下列地址是示例值。正式使用时将 `--advertise` 换成客户端和其他成员能到达的地址。放通所选 UDP 服务端口及相应中继范围。双栈使用 `--listen [::]:7443` 加 `--advertise-alternate [IPv6地址]:7443`。确保两个地址实际指向同一节点。

```sh
braidpath mesh-server --dir local/a --id a --listen 0.0.0.0:7443 \
  --advertise 192.0.2.10:7443 --proxy --tcp-target 127.0.0.1:8443 \
  --target 127.0.0.1:9000 --relay-ports 44400-44463
```

首个节点在空目录生成 `server-key.json` 和 `client-key.json`。前者包含集群签发密钥，只有受信任的成员服务器才能持有。后者是访问集群的共享客户端凭据。不要将服务端密钥交给客户端。首次加入其他成员时通过安全方式复制服务端密钥并使用任一可达成员做引导。

```sh
braidpath mesh-server --dir local/b --id b --listen 0.0.0.0:7443 \
  --advertise 192.0.2.20:7443 --join 192.0.2.10:7443 \
  --join-key local/server-key.json --relay-ports 44400-44463 --proxy
```

每个节点既能提供出口业务，也可只提供入口。使用唯一的 1–31 位字母、数字、连字符或下划线 ID。重启沿用自己的目录和 ID。已加入节点会保存其他成员的地址提示，重启时可以不带加入参数。改变公布地址会增加节点的地址版本。节点每 5 秒交换目录，直接确认过的成员在 20 秒内视作活跃。最多 32 个成员。

客户端安全取得 `client-key.json` 后运行。多个引导节点可以重复传 `--connect`。引导节点和实际出口可以不同。

```sh
braidpath nodes --connect 192.0.2.20:7443 --connection-key local/client-key.json --dir local/client
braidpath mesh-status --connect 192.0.2.20:7443 --connection-key local/client-key.json --dir local/client

braidpath proxy-client --connect 192.0.2.20:7443 --connection-key local/client-key.json \
  --dir local/client --exit a --exit b --game-exit a --tcp-forward a=127.0.0.1:9443 \
  --stats-file local/proxy.json

braidpath mesh-client --connect 192.0.2.20:7443 --connection-key local/client-key.json \
  --dir local/fixed --exit a --listen 127.0.0.1:7000 --tcp-listen 127.0.0.1:9444
```

- 普通端口从 `--listen` 起递增，默认 1080。游戏端口从 `--game-listen` 起递增，默认 1090。也可使用 `--socks5 a=127.0.0.1:2080` 和 `--game-socks5 a=127.0.0.1:2090` 显式安排。客户端最多选择 8 个不同出口、16 个监听。代理入口必须绑定回环地址。
- HTTP CONNECT 只支持 TCP。SOCKS5 支持无需本地认证的 CONNECT 和 UDP ASSOCIATE。UDP 关联绑定到控制连接和首个匹配的客户端端口，应用应保持控制连接打开。每个 UDP 数据报最多 4096 字节，不支持 SOCKS FRAG。
- 域名在出口解析。出口只尝试已检查的解析地址，默认排除内网、回环、链路本地和保留地址等。只有明确授权内网访问时才启用 `--proxy-allow-private`。所有持有客户端凭据的用户享有相同的出口权限。按实际目标设置出口防火墙边界。
- 入口失效时有机会通过存活路径继续使用同一连接。出口重启或丢失全部路径会终止原 TCP 连接，应用必须重连。不会改用另一个出口。启动期间或断网期间未接入的 UDP 可能丢失。

## 多网卡、限速与诊断

`--paths` 默认 4，范围 1–8，按出口、模式及 TCP/UDP 分别计算。只有 UDP 或只有 TCP 的固定转发只建所需连接。双用途代理会分别维护 TCP 和 UDP 连接。每个通过中继建立的连接占用一个动态端口和一条授权控制连接。为所有客户端、出口和模式预留足够的中继端口。端口租约随控制连接释放。

只有一个直达入口且客户端没有设置发送上限时，默认 TCP 最多保留两条连接。默认 UDP 起初最多两条，检测到活跃流量且链路有余量时可增至四条。游戏模式最多保留四条，均受 `--paths` 限制。默认 TCP 中标记为 `standby` 的连接优先给小请求和故障接替使用。设置限速后，游戏模式最多保留两条直达连接。需要严格限制连接数时用 `--paths 1`，这会失去独立队列提供的保护。握手阶段还可能出现短时并行尝试。

- 重复 `--source-ip` 指定本地源 IP，或在 Linux、macOS 重复 `--interface` 绑定设备。两种方式互斥。绑定设备需要相应的系统权限。路径数至少覆盖所选网卡数。源地址所用 IP 族应与入口匹配。
- macOS 用 `networksetup -listallhardwareports` 查设备名，Linux 用 `ip -br link`。例如在客户端命令末尾加 `--interface en0 --interface en1 --paths 2`，设备名换成实际值。Linux 上可用 `--interface eth0 --interface eth1 --paths 2`。按顺序从 0 编号。
- 检查 `--stats-file` 的 `links[].session.paths[]`，确认不同 `uplink` 上的 `tx_bytes` 和 `rx_bytes` 在同一条应用连接传输时都增长。两个网卡可能共用同一条宽带，需另外核对各出口和接口流量。操作系统须已配置好各自的地址和路由。
- `--rate-bps` 设置客户端发送总上限。重复 `--group-rate-bps 0:10000000` 指定按出现顺序从 0 开始编号的上行接口上限。服务端用 `--max-rate-bps` 控制发送总量。未指定时自动适应。最小配置为 8000 bit/s。限速按提交的载荷或转发数据计费，允许短突发。协议开销、确认和原生重传会使网卡流量更大。
- 使用 `--stats-file` 原子更新最新 JSON，或用 `--stats-jsonl` 按 `--stats-interval-ms` 追加采样，默认间隔为 1000 毫秒。自行轮换日志。Unix 客户端可用 `--status-socket local/status.sock` 和 `braidpath client-status --socket local/status.sock` 实时查询。
- 检查 `links[].traffic`、`session.paths`、`rtt_us`、`queue_us`、`loss`、`cwnd`、`tx_bytes`、`rx_bytes`、`protection_tx` 和 `rescued_bytes_tx`。路径的 `loss` 是根据近期已确认和已判丢的 QUIC 字节估算的损失比例，用于调度。应用的实际到达率须从两端收发记录计算。连接更新后路径计数重新开始。时间戳为 UTC Unix 毫秒。
- `open_retries` 统计附加建连请求，包含并发提交和延迟重试。`late_stripes` 统计到达时流已关闭的分片。`last_stream_error` 记录最近一次入站流错误。路径上的 `protection_tx` 含 UDP 副本、纠错及 TCP 附加校验。`repaired_stream_bytes` 为接收端利用校验提前补齐的原始字节数。
- 路径上的 `outbound_extra_us` 表示相对当轮最快去程多出的微秒数。没有可比较的样本时为 `null`。`startup_bps` 记录建立路径时测得的窄带起速提示，0 表示未采纳。该值保留用于诊断，实际调速会随反馈更新。
- 会话的 `ordered_parity_tx` 记录已提交的有序 UDP 校验包数，`ordered_recovered` 记录先于原流重建并送入接收队列的记录数。原流可能只是晚到。两者均不代表应用丢包数。
- 路径的 `controller.recovery_probes` 是本连接在有丢包且排队很低时，按本轮新确认量尝试扩大窗口的累计次数。相邻快照的差值可以用来判断这项探测是否发生。后续的发送节奏和限额仍会影响实测速率。
- `controller.return_recovered` 表示已观察到本路径的回程延迟先升后降。`controller.startup_retested` 表示控制器据此恢复了起速探测。ECN 或持续拥塞会撤销该状态。
- 路径上的 `accepted_bytes` 是接收端确认且能唯一归于该路径的数据量，`delivery_bps` 是按接收端时钟估计的比特率。重复发送过的块不参与估计，0 表示没有有效样本。
- `receiver_pauses` 累计本端写入目标时进入背压的次数，持续等待期间的重复通知不重复计数。`backpressured_streams` 是当前收到对端背压通知、暂停发送的流数。
- `progress_batches_tx` 统计发起的进度批次，同批跨路副本只计一次。`progress_reports_tx` 统计批次内的流进度报告数，`out_of_order_reports_tx` 统计包含乱序数据的报告。`max_reorder_bytes` 是单条流在报告时保留的乱序数据峰值，`gap_repairs_tx` 是因交付缺口安排补发的字节数。`tail_probes_tx` 是同一路由上为未获交付确认的短请求及半关闭标记安排的延时补发次数。
- 中继的 `dropped` 合计上下行限速丢弃 `limited_up`、`limited_down`、队列已满 `queue_full`、映射超限 `peer_limit` 与转发任务错误 `peer_errors`。这些事件不等同于网络丢包。上下行的 `deferred_up`、`deferred_down` 记录进入延迟发送的次数。
- 同一会话里 `route` 相同的路径使用相同的入口、上行和中继组合。不同编号仍可能共享底层瓶颈。
- `controller.mtu` 表示当前 QUIC 的 UDP 载荷上限。`controller` 下的 `startup`、`baseline_us`、`delivered_bps` 和 `train_bps` 用于排查启动速度和窗口变化。样本不足时部分估计会为空。`standing_us` 为持续排队的估计值，`variation_us` 为控制器近期观测到的波动。`warm_bytes` 和 `probe_bytes` 分别记录复用近期交付速率和首次 UDP 突发获得的额外窗口字节数。
