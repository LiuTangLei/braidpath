# 验证与测量

[运行指南](runtime.md) · [传输设计](architecture.md)

测试使用临时身份，应用和回显目标绑定本地回环地址。保留所有运行记录，包括失败、未完成和重试。按 UTC 记录时刻。窗口用 `window_a`、`window_b` 等中性标识，每次创建新文件。原始配置、拓扑、抓取、测量和分析都留在忽略提交的 `local/`。

## 功能测试

需要 Rust 1.88 或更新版本、C 编译工具链和 Python 3.9 或更新版本。Python 用例只使用标准库。

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --release --locked
python3 -m unittest discover -s bench -v
python3 -m unittest discover -s scripts -p 'test_*.py'
```

- Rust 测试覆盖纠错块的丢失组合、乱序、重复、超过可恢复上限、可变长度尾片、分片去重、目的地址策略、速率预算、路径选择和拥塞反馈。
- Python 进程测试默认使用 `target/release/braidpath`，也可用 `BRAIDPATH_BIN` 指定对应操作系统的可执行文件。用例实际启停出口、入口和中继，验证证书、口令、代理权限、HTTP CONNECT 的首包、SOCKS5、固定 TCP/UDP、双栈、半关闭、并发、限速、组网和重启。游戏模式还验证两个入口共用四个路径名额时，临时中断中继仍能通过直达入口交付，且应用收不到重复副本。IPv6 不可用时单独标记跳过。
- Windows 上使用 `python -m unittest discover -s scripts -p test_release.py` 和 `.\scripts\test-install.ps1` 验证安装与打包。交叉编译只检查生成物，运行行为需在相应系统单独验证。

## 公网配对测量

1. 核对两个构建的散列值。各自启动匹配的客户端、服务端和可选中继，使用独立的新端口、临时目录和凭据。避开现有服务的监听端口及中继分配范围。限制中继来源和目的地，关闭公网代理。确认实际路由通过待测公网路径。
2. 事先记录方向、数据量、发送上限、测量时段、回显频率和截止时间。给测试进程单独的资源限制和超时。监测现有服务进程、网卡丢弃、可用内存和 CPU。触发保护就停止该窗口并保留已完成部分。结束后回读服务进程和程序散列，检查临时端口已释放。
3. 同时向两个构建的默认及游戏端口发送带序号的相同小包，每轮交替发送顺序。按序号匹配，记录各自的发送时刻和首次完整返回时刻。分别报告空闲、负载、全程及同一序号的往返时间差。需要同时看准时率和缺失数，未收到的包也计入准时率分母。
4. 大流量按方向错开，交替安排先后顺序。公网 TCP 测量使用带序号的 32 KiB 数据块，从发出请求算到接收完成或收回摘要，校验完整内容的 SHA-256。UDP 批量回显按实际发送时段分别计算提交、返回和按时返回的有效载荷速率。发送上限附近的结果只能说明该负载下的表现。
5. 加测丢包变化时，仅在测试程序的回环转发器对指定临时端口的两个方向独立丢包，记录随机种子和实际计数。在同一会话内切换丢包率并恢复，分开报告自然公网和附加丢包结果。保持主机路由、系统队列、防火墙和已有服务不变。

游戏模式以没有批量传输时的小包延迟、按时到达比例和丢包恢复表现为主。单列与大流量同时运行的数据，用来观察共享链路上的排队。默认模式分别看双向有效吞吐、独立小包延迟和传输中的延迟。

两个构建的长流量处于相邻时段，可能经历不同的背景负载。不同连接也可能被网络分配到不同路径。配对结果只描述当次测量，单次差值不能给出任意公网环境的性能保证。

## 可控路径实验

`bench/measure.py` 在客户端与出口之间放置用户态 UDP 队列。每条路的两个方向分别维护 FIFO、传播延迟、串行发送时间和可复现的随机丢包序列。丢包参数为 0 到 1 之间的小数。默认单向延迟 10 毫秒，每路每方向 30 Mbps，额外排队预算 15 毫秒。Python 调度、主机负载和回环套接字也会影响测量。模拟结果不能直接预测真实线路。

```sh
python3 bench/measure.py window_a --flow tcp --paths 0 --mib 64
python3 bench/measure.py window_b --flow mixed --paths 2 --mib 24 --count 480 --timeline
python3 bench/measure.py window_c --flow cut --paths 2 --loss .04 --mib 6
python3 bench/measure.py window_d --flow transition --game --count 420 --pps 120 --size 160
python3 bench/measure.py window_e --flow send --paths 2 --loss .06 --size 1024 --pps 3400 --count 10200
python3 bench/measure.py window_f --flow receive --paths 2 --loss .06 --size 1024 --pps 3400 --count 10200
```

| 选项 | 测量内容 |
| --- | --- |
| `--paths 0` | 直接走本地加密隧道，跳过队列模型 |
| `--flow mixed` | 上传和下载分别叠加双向 UDP 回显 |
| `--flow cut` | 上传开始 250 毫秒后切断第一条路的两个方向，保持到下载结束 |
| `--flow transition` | 在同一会话依次切换 0%、12%、0% 随机丢包，观察副本和延迟变化 |
| `--flow send` / `receive` | 固定 UDP 单向发送，发送方和接收方各自统计 |
| `--timeline` | 约每 100 毫秒收集路径、队列、窗口和服务端状态 |

## Linux 内核队列实验

只在可丢弃且网络完全隔离的 Linux 容器运行。不要使用宿主网络。容器只需要 `NET_ADMIN` 修改自己的回环队列。脚本会检查容器标识、活动接口和 UDP 分段设置。提供与容器 CPU 架构一致的 Linux 可执行文件。以下命令在 Linux 主机使用本机构建。

```sh
mkdir -p local/v1
docker build -t braidpath-lab -f bench/Dockerfile.netem bench
docker run --rm --network none --cap-add NET_ADMIN \
  -v "$PWD/target/release/braidpath:/app/braidpath:ro" \
  -v "$PWD/bench:/app/bench:ro" \
  -v "$PWD/local/v1:/app/local/v1:rw" \
  braidpath-lab window_g --mbps 30 --delay-ms 10 --loss 10 --mib 12 --count 640
```

这里的 `--loss` 单位为百分数。上、下行分别整形，按服务端 UDP 端口过滤加密流量。目标服务和应用本地套接字不参与整形。关闭 GSO、GRO、TSO 和 UDP 分段后测量。队列上限用 1480 字节数据包近似，记录实际计数。内核随机过程不保证相同丢包位置。`--correlation` 调节相邻随机事件的相关性，实测损失比例可能偏离输入值。

每轮先传 TCP，再延迟 150 毫秒发出 128 字节、每秒 200 个的 UDP 回显。依次测上传和下载。默认使用普通模式。加 `--game` 让两种流量都走游戏入口，或加 `--side-game` 让普通 TCP 和独立游戏 UDP 同时竞争同一条链路。设置不同负载时使用新的窗口标识。

## 怎样读结果

- JSONL 首条记录保存程序 SHA-256、实验参数和 UTC 时刻。功能比较应使用同样的节点资源、带宽、延迟、排队、丢包、业务载荷和计时口径。保留直接路径和已有基线。每次改动只运行与改动有关的场景。
- TCP 传输按 64 KiB 编号。接收方计算完整载荷 SHA-256，只有一致才能标为 `verified`。`setup_ms` 计到目标返回预备字节，`mbps` 按此后时间计算有效载荷吞吐，`including_setup_mbps` 包含连接准备时间。上传结束包括收回摘要的等待。
- UDP 回显使用同一端的单调时钟。P50、P95、P99 按收到的唯一序号计算。另列发送、收到、缺失、重复、乱序和在阈值内收到的数量。准时率的分母是全部预期报文。单向测试只报告接收速率和完整性。
- 检查 `transfer_pending_at_probe_end` 和采样时间。若批量传输提前结束，尾部可能包含空载样本。内核实验中的 `directions` 是对应两个队列在传输窗口内的字节、包和丢弃增量。计算双向总量时包括业务、加密、确认、保护、重传和同时运行的回显。它不包含被队列提前丢弃的全部成本，也没有物理链路层开销。
- 关注端到端完成、可接受的排队和负载下的稳定性。独立路径和共享瓶颈要分别测。真实线路上的无线突发、拥塞公平性、设备 CPU、NAT 和长时间稳定性需要现场验证。
