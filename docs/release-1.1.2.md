# BraidPath 1.1.2 版本说明

[安装并自检](../README.zh.md#安装与自检) · [下载与校验](https://github.com/LiuTangLei/braidpath/releases/tag/v1.1.2) · [升级和回退](runtime.md#升级与卸载)

## 安装后先验证

大多数用户只需安装普通版，运行 `braidpath self-test`。WebTransport、TCP 和 UDP 都显示 `OK` 后，就可以使用安装器打印的两条命令在本机试用代理。自检仅使用本机随机端口和临时凭据。远端入口、实际路由和可用带宽需要另行测量。

在已有网站启用 WebTransport 时，另装 `braidpath-caddy`。只有需要 Chromium 的 TLS 握手时才需安装 `braidpath-chromium`。两个可选组件支持 Linux amd64、Linux arm64 和 macOS arm64。[本机网关示例](webtransport.md#在同一台机器试用)新增三秒退出等待上限。先停客户端，再停网关。到期仍在进行的请求可能中断，已有站点自行决定排空策略。

## 多网卡与单条连接

- macOS 现在可以像 Linux 一样重复指定 `--interface`。例如设备名为 `en0`、`en1` 时，在客户端命令追加 `--interface en0 --interface en1 --paths 2`。先用 `networksetup -listallhardwareports` 核对名称。设备名无效会在启动时报错。
- 检查状态文件中每个 `uplink` 的收发字节变化。一条应用 TCP 连接仍只连接一次目标。两个接口可能共用网关，合并收益取决于实际瓶颈。[单线与多线对照](validation.md#单条-tcp-连接的跨机聚合)提供独立限速、按设备或按源地址选择的隔离实验。

## 文件同步期间的响应

- 普通、未限速的 WebTransport 客户端与 Caddy 网关按包读取有序 SOCKS5 UDP。线路出现丢包且有空间时，可用交错校验提前补齐相邻缺口。没有可用校验时由原流继续交付。新计数 `ordered_parity_tx` 和 `ordered_recovered` 分别表示发出的校验和提前重建的记录。乱序也可能触发重建。
- 文件上传与下载并行时，短往返线路减少提前排队的上传数据，为回执和交互请求留出空间。同一条 TCP 连接中的后续请求仍须等待前面的字节。
- Caddy 上普通 HTTP/3 网站与隧道同时下载时，根据近期大块写入、窗口和持续排队调整发包节奏。网站的访问控制、令牌校验及独立连接的流量控制均不变。[测试方法](validation.md#文件同步时的交互)分别检查同端口的两条连接与同一条 QUIC 连接。

## 升级与回退

1.1.0 和 1.1.1 使用新脚本并沿用原安装目录。保留配置、密钥和状态，已有 Caddyfile 不会自动加入退出等待上限。Unix 更新后按需重启对应进程，Windows 更新前退出程序。客户端与网关请配套升级。

需要回退时，撤下 macOS 新增的 `--interface` 参数，按原组件用 `--version v1.1.1` 或 `-Version v1.1.1` 安装。1.0.x 请按[迁移步骤](runtime.md#从-101-迁移与回退)准备独立目录、端口、凭据和状态。
