# 用预编译包启动 WebTransport

网关在一个 Caddy 程序内包含标准模块、BraidPath 和可单独启用的 forward_proxy。BraidPath 只在配置了它的站点上工作，使用 Caddy 的实验性 WebTransport 接口。网关终止这条 QUIC 连接的 TLS，应用访问 HTTPS 网站时仍自行验证目标网站。

## 安装

**已下载候选版组件时**，使用同版本的安装脚本和原始压缩包，不要解包后单独复制可执行文件。以下命令以 Linux arm64 网关为例，先核对来自可信来源的 SHA-256，再指定独立目录。客户端用同样的方法选择 `--component chromium` 和对应压缩包。

```sh
bp="$HOME/.local/braidpath-1.1.3-preview"
sh install.sh --component caddy --local ./braidpath-caddy-1.1.3-linux-arm64.tar.gz --prefix "$bp"
```

**使用稳定版时**，以下命令固定下载安装 1.1.2。

在 Linux amd64、Linux arm64 或 macOS arm64 的空目录下载 [install.sh](https://github.com/LiuTangLei/braidpath/releases/download/v1.1.2/install.sh)，对照 [SHA256SUMS](https://github.com/LiuTangLei/braidpath/releases/download/v1.1.2/SHA256SUMS) 核对脚本。在对应机器上选装。使用普通版客户端时跳过第二条安装命令，客户端与网关使用同一发行版。

```sh
bp="$HOME/.local/braidpath-1.1"
sh install.sh --version v1.1.2 --prefix "$bp" --component caddy
sh install.sh --version v1.1.2 --prefix "$bp" --component chromium
```

网关安装为 `braidpath-caddy`，保留已有的 `caddy`。首次安装在 `$bp/etc/braidpath-caddy` 准备本机示例和私有令牌。握手版客户端可独立运行 `"$bp/bin/braidpath-chromium" self-test`。普通版也支持 WebTransport，使用 `"$bp/bin/braidpath"` 即可。

## 在同一台机器试用

第一个终端启动网关。新装示例只绑定回环地址，使用 Caddy 本地 CA，不会安装系统信任。若是升级，请先确认保留下来的 Caddyfile 仍是本机示例。

```sh
bp="$HOME/.local/braidpath-1.1"
cd "$bp/etc/braidpath-caddy"
gateway="$bp/bin/braidpath-caddy"
```

若手动使用压缩包，请先校验、解压，然后用以下命令替代上面的目录和程序设置。两个扩展的 Linux 压缩包均为静态链接。

```sh
# Run in the extracted gateway directory
gateway="$PWD/caddy"
mkdir -p local
test -e local/token || (umask 077 && openssl rand -hex 32 > local/token)
```

两种安装方式都在对应的 Caddyfile 目录执行以下命令。

```sh
export XDG_DATA_HOME="$PWD/local/caddy-data"
export XDG_CONFIG_HOME="$PWD/local/caddy-config"
"$gateway" validate --config Caddyfile &&
  "$gateway" run --config Caddyfile
```

证书签发完毕后在第二个终端执行。手动解压时，请切换到网关解压目录，把 `client` 改为客户端程序的完整路径。

```sh
bp="$HOME/.local/braidpath-1.1"
cd "$bp/etc/braidpath-caddy"
client="$bp/bin/braidpath-chromium"
ca=local/caddy-data/caddy/pki/authorities/local/root.crt
curl --cacert "$ca" https://localhost:7443/transport
"$client" client --webtransport --entrance 127.0.0.1:7443 \
  --server-name localhost --ca "$ca" --token-file local/token \
  --proxy-listen 127.0.0.1:11080
```

普通网站会返回 `Web site online`。将应用的 SOCKS5 或 HTTP CONNECT 代理设为 `127.0.0.1:11080`。可在第三个终端通过此代理访问自有测试站点，检查内容和状态码。结束时先在客户端按 Ctrl+C，再停止网关。新装的本机示例配置了 `grace_period 3s`。Caddy 最多等待三秒排空，仍在传输的连接可能中断。升级会保留原有 Caddyfile。

## 加入已有网站

把 `webtransport` 加入全局 `servers`，将 `braidpath` 块放入目标 HTTPS 站点。保留原有网站处理逻辑和证书管理。示例中的 `proxy` 为令牌持有者提供出站访问，请限制可访问的目标。将令牌和私钥保存在网站根目录外，令牌仅供对应进程读取。部署前检查 Caddy 配置并确保站点端口同时允许 TCP 和 UDP。

在客户端目录执行，替换域名并安全传入相同的令牌。使用公开可信证书时可直接使用内置可信根。私有 CA 只需传递 CA 的公开证书并指定 `--ca`。即使入口使用 IP 地址，`--server-name` 仍填写证书匹配的 DNS 名称。

```sh
./braidpath-chromium client --webtransport \
  --entrance app.example.com:443 --server-name app.example.com \
  --token-file ./token --proxy-listen 127.0.0.1:1080
```

握手版客户端使用 BoringSSL 和 Quinn，不需要浏览器。普通客户端使用 rustls。同一进程内重连时，可用 0-RTT 提前发送 HTTP/3 控制流和 SETTINGS。认证令牌、CONNECT 和业务数据均等握手确认后才发送。首次连接仍需完整握手。
