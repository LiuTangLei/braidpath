# BraidPath 1.1.3 候选版

[安装稳定版](../README.zh.md#安装与自检) · [传输机制](architecture.md) · [验证方法](validation.md)

## 独立试用

在仓库根目录构建普通版。以下示例使用独立目录，直接执行当前构建产物。自检使用本机回环地址与临时凭据，不注册服务。

```sh
cargo build --release --locked --bin braidpath
./target/release/braidpath --version
./target/release/braidpath self-test
```

需要安装到独立目录时，用本次构建得到的本地文件。运行前确认文件来源。Caddy 从 [h3](../h3/README.md) 构建，Chromium 握手客户端见[构建说明](../chromium/README.md)。客户端、网关和测试节点请使用同一版本，尤其是有序 UDP 的校验记录已更换编号和分组方式。

```sh
bp="$HOME/.local/braidpath-1.1.3-rc3"
sh install.sh --local ./target/release/braidpath --prefix "$bp" --self-test
```

普通版和 Chromium 客户端可加 `--self-test`，让安装器在替换程序前验证本机 WebTransport、TCP 和 UDP。自检失败时，保留原程序、配置和安装记录。Caddy 使用单独的模块与版本检查。Windows 普通版在 PowerShell 中使用 `-SelfTest`，例如在已构建项目的根目录执行

```powershell
$bp = Join-Path $env:LOCALAPPDATA BraidPath-1.1.3-rc3
.\install.ps1 -Local .\target\release\braidpath.exe -InstallDir $bp -SelfTest
```

退出试用程序后，运行 `sh install.sh --prefix "$bp" --remove` 移除普通版。Windows 使用 `.\install.ps1 -InstallDir $bp -Remove`。配置和状态仍保留在试用目录。原稳定版可继续使用。

## 传输变化

- **一条 TCP 连接跨多个入口**。网关按各路径实际收讫或取消的字节释放预留。相同记录的不同副本分别结算。连续小响应后，长往返连接可用及时到达的确认延续已有的起步样本。过期样本、发生拥塞的样本和空闲连接都不能凭此增加额度。
- **断线恢复**。已接入的 WebTransport 路径探测超时后，可直接尝试重新加入原会话。其他路径仍能转发流量时，应用继续使用原来的 TCP 连接。
- **Windows 普通版**。部分 Winsock 提供程序不支持 QUIC 所用的 IP 套接字选项。若初始化返回不支持选项或不支持操作，改用同一绑定的逐包收发，保持 QUIC、证书验证和加密。此时不使用 ECN、分段卸载或路径 MTU 探测，其他初始化错误仍会报告。
- **Linux 普通版**。按所选接口和源地址读取路由 MTU，限制对端发来的 QUIC 数据报大小。查询使用独立套接字，不额外发送探测包。中继后的路径仍可能有更小的 MTU，测试时要同时查看分片与重组计数。
- **文件与交互并行**。短往返线路上，同站网站下载和隧道分开调整发包节奏。窄带上同时有文件上传和实时消息时，客户端分小批发包。有序消息持续排队或发生丢包时，文件流暂缓提速。中等往返线路在最初几批确认后按实测交付速度探测带宽，排队和丢包后限制快速恢复。
- **连续请求与分段下载**。普通 TCP 回程在短暂停顿后可以先送下一条响应的前 1 KiB，即使上一条响应还有少量数据等待确认。中等往返线路丢包恢复后，网关在分段间短暂保留实测的发包速率上限。
- **下载后转上传**。长往返线路只丢失少量控制报文时，客户端在上传起步时将它们计入丢包率，避免一直等待常规采样期结束。单向上传起步时，若尚无完整的无排队轮次，客户端可以依据已确认的大部分窗口和三份速率样本提前估算容量。
- **有序 SOCKS5 UDP**。将十二条等长记录交错分成三行。满足条件时，每行用一条校验提前补一处缺口。相邻三条记录分属不同行。校验自身丢失、条件不满足或一行有多个缺口时，可靠流继续交付。四条记录对应一条校验的上限保持不变。

自检只能验证本机的 WebTransport、TCP 和 UDP 通路。评估升级效果时，在相同入口与上联下分别测两个版本。再用同一版本对照单路、多入口和[双上联](validation.md#在隔离环境验证双上联)，逐项核对同一条 TCP 的有效速度、首字节时间、分段交付耗时、交互延迟、丢包与内容一致性。
