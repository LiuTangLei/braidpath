# BraidPath 1.1.1 版本说明

[安装并自检](../README.zh.md#安装与自检) · [下载与校验](https://github.com/LiuTangLei/braidpath/releases/tag/v1.1.1) · [1.1.0 的传输与网关变化](release-1.1.0.md)

## 安装哪个程序

| 需求 | 选择 | 安装后如何验证 |
| --- | --- | --- |
| 连接已有入口、搭建普通出口或组建 Mesh | Linux、macOS、FreeBSD 用 `install.sh`，Windows 用 `install.ps1` | `braidpath self-test` |
| 在站点启用 WebTransport | `install.sh --component caddy` | `braidpath-caddy list-modules` 应列出 `http.handlers.braidpath` |
| 使用 Chromium 的 TLS 握手 | `install.sh --component chromium` | `braidpath-chromium self-test` |

只连接现有 WebTransport 网关时，普通版就够用。两个可选组件支持 Linux amd64、Linux arm64 和 macOS arm64。安装器检查下载的 SHA-256、程序版本或网关模块及构建提交。网关使用独立文件名，系统的 `caddy` 和站点配置保持原样。[本机试用网关](webtransport.md)

## 第一次启动

- `self-test` 使用临时身份和本机随机端口，通过认证后的 WebTransport 分别核对 TCP、UDP 请求和回复。三项检查通过后退出，无需远端服务器。
- 普通版示例只监听 `127.0.0.1:4433`。照安装器打印的两条命令启动出口和代理，再将应用指向 `127.0.0.1:11080`。新装默认不创建启动项，不修改系统代理或防火墙。
- Windows 的 `-AddToPath` 可让直接运行脚本的 PowerShell 会话立即找到程序。Unix 会提示当前终端需要的 PATH 设置。

## 升级、回退与卸载

从 1.1.0 升级时沿用安装目录。Unix 会沿用受管服务类型，运行中的进程需要在合适的时间重启。Windows 请先退出正在运行的程序。配置、密钥和状态会保留，旧模板里的 `CHANGE_ME` 仍需手动设置。脚本不接管手工安装的程序。

使用 `--version v1.1.0` 或 `-Version v1.1.0` 可回退程序。卸载时选择对应组件，保留配置和密钥。1.0.x 迁移到 1.1 仍需独立目录、端口、凭据和状态。[具体命令与迁移步骤](runtime.md#从-110-升级与卸载)

本次补丁沿用 1.1.0 的传输协议和调度策略。自检结果仅反映本机转发，跨机和多宽带场景请按[验证方法](validation.md#单条-tcp-连接的跨机聚合)测量。
