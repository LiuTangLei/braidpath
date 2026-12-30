# 用预编译包启动 WebTransport

网关使用 `braidpath-caddy` 压缩包内的 `caddy`。客户端可选 `braidpath-chromium` 压缩包内的同名程序，或普通的 `braidpath`。请使用同一版本的网关和客户端，按各自运行机器选择 Linux amd64、Linux arm64 或 macOS arm64。先根据同一发布页的 `SHA256SUMS` 核对文件，再解压。Linux 的两类压缩包使用静态链接。

单个 Caddy 程序包含标准模块、BraidPath 和可独立启用的 forward_proxy。BraidPath 只在配置了它的站点上工作，使用 Caddy 的实验性 WebTransport 接口。网关负责终止这条 QUIC 连接的 TLS。应用访问 HTTPS 网站时仍自行验证目标网站。

## 在同一台机器试用

在网关解压目录执行。自带的 Caddyfile 只监听回环地址，使用本地 CA，跳过安装系统信任。

```sh
mkdir -p local
test -e local/token || (umask 077 && openssl rand -hex 32 > local/token)
export XDG_DATA_HOME="$PWD/local/caddy-data"
export XDG_CONFIG_HOME="$PWD/local/caddy-config"
./caddy validate --config Caddyfile
./caddy run --config Caddyfile
```

等证书签发完毕后，在相同目录打开另一个终端。把 `client` 改为客户端可执行文件的路径。普通客户端也可使用以下参数。

```sh
client=/path/to/braidpath-chromium
ca=local/caddy-data/caddy/pki/authorities/local/root.crt
curl --cacert "$ca" https://localhost:7443/transport
"$client" client --webtransport --entrance 127.0.0.1:7443 \
  --server-name localhost --ca "$ca" --token-file local/token \
  --proxy-listen 127.0.0.1:1080
```

普通网站会返回 `Web site online`。将应用的 SOCKS5 或 HTTP CONNECT 代理设为 `127.0.0.1:1080`。可在第三个终端通过此代理访问自有测试站点，检查内容和状态码。

## 加入已有网站

把 `webtransport` 加入全局 `servers`，将 `braidpath` 块放入目标 HTTPS 站点。保留原有网站处理逻辑和证书管理。示例中的 `proxy` 为令牌持有者提供出站访问，请限制可访问的目标。将令牌和私钥保存在网站根目录外，令牌仅供对应进程读取。部署前检查 Caddy 配置并确保站点端口同时允许 TCP 和 UDP。

在客户端目录执行，替换域名并安全传入相同的令牌。使用公开可信证书时可直接使用内置可信根。私有 CA 只需传递 CA 的公开证书并指定 `--ca`。即使入口使用 IP 地址，`--server-name` 仍填写证书匹配的 DNS 名称。

```sh
./braidpath-chromium client --webtransport \
  --entrance app.example.com:443 --server-name app.example.com \
  --token-file ./token --proxy-listen 127.0.0.1:1080
```

握手版客户端使用 BoringSSL 和 Quinn，不需要浏览器。普通客户端使用 rustls。同一进程内重连时，可用 0-RTT 提前发送 HTTP/3 控制流和 SETTINGS。认证令牌、CONNECT 和业务数据均等握手确认后才发送。首次连接仍需完整握手。
