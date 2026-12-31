# Chrome 握手版客户端

[安装预编译握手版客户端和本机试用](../docs/webtransport.md)

`braidpath-chromium` 是单个命令行程序。独立客户端使用 `--webtransport` 时，BoringSSL 负责 QUIC 的 TLS 1.3 握手，Quinn 管理 UDP 套接字、收发和拥塞控制，Rust 处理 HTTP/3、WebTransport 和 BraidPath 分片。Caddy 终止这条连接的 TLS。目标网站的 HTTPS 仍由访问网站的应用验证。

客户端无需浏览器、用户配置目录、本地网页、WebSocket 桥或外部证书服务。普通 `braidpath` 仍使用 rustls。两种构建的原生 QUIC、Mesh 和站点检查命令都使用原来的传输实现。

## 使用

```sh
braidpath-chromium client --webtransport \
  --entrance app.example.com:443 --server-name app.example.com \
  --token-file ./token --proxy-listen 127.0.0.1:1080
```

- `--server-name` 填写站点的 DNS 名称。`--entrance` 可以是解析到该网关的主机名，也可以是地址。网关配置见 [Caddy 模块](../h3/README.md)。
- 默认使用 Web PKI 可信根验证站点证书链和名称。校验复用 Rust 的 WebPKI 验证器，每条连接只进行一次 TLS 握手。Caddy 续期后无需分发公开站点的叶证书。
- 私有 CA 可通过 `--ca` 指定 PEM 格式的 CA 证书集合。它替代内置根证书，检查规则与公开证书一致。用相同的 CA 续期时，客户端无需更换文件。
- 私有测试也可通过 `--ca` 单独固定一张有效期不超过 14 天的 EC 或 Ed25519 叶证书。客户端检查证书域名、有效时间和完整 DER，恢复时重新校验证书。更换叶证书后需更新客户端文件并重启进程。
- 状态中的 `transport` 为 `webtransport`，`tls` 为 `boringssl`。同一进程按域名取用一次性会话票据。只有 HTTP/3 SETTINGS 可以提前发出。握手确认并收到本次服务端设置后才发 CONNECT、令牌和业务数据。可从客户端 `zero_rtt` 和 Caddy 调试日志的 `BraidPath WebTransport admission` 两端核对尝试、接受和拒绝。
- 同一入口并行重连时，主连接可取用票据，备用连接执行完整握手并把新票据交回同一缓存。已有其他路径在线时，恢复候选先完成 HTTP/3 SETTINGS 交换，胜出的连接才发送 CONNECT。若备用连接先恢复，客户端不会为该连接增加 0-RTT 计数。

## 握手范围

参考 [NaïveProxy 固定的 Chromium 源码](https://github.com/klzgrad/naiveproxy/tree/6acbded5dc48d0c5abcb08364c6bcdbf451329b1/src/third_party/boringssl)，使用 [BoringSSL ac39ea6](https://github.com/google/boringssl/tree/ac39ea6853833c1f18fd23614091d11855e71752) 和 [quinn-boring 8aeaa43](https://github.com/quinn-rs/quinn-boring/tree/8aeaa43a82ffa75cb4621a7fb1211c10f047d02e)。构建脚本固定源包的 SHA-256 摘要。`quinn-boring.patch` 接入证书验证回调、恢复复核和 h3 ALPS，`transport.rs` 处理 Quinn 公开配置未覆盖的传输参数。

对照时用真实 Chrome 打开同一站点的专用 WebTransport 连接。在测试端分别记录 TLS 版本、ALPN、密码套件、支持组、签名算法、扩展类型及公开参数、密钥交换组和长度，以及 QUIC 传输参数。忽略随机数、密钥内容、保留值和随机化顺序。普通网页浏览、HTTP/2、HTTP/3 设置与优先级、分包、重传策略和后续流量时序都超出这项比较的范围。不同 Chrome 版本和平台可能改变握手。

## 数据传输

握手版使用 [Quinn 0.11.12 的接收补丁](quinn.patch)。每批 UDP 包读出后按运行时的时钟记录一次接收时间，避免调度停顿让后续批次沿用较早的时间戳，低估往返时间。

Chrome 握手版不声明 `min_ack_delay`，网关不会向它请求 ACK_FREQUENCY。客户端只对承载普通 TCP 的专用连接启用 [本地 ACK 批处理](quinn-proto.patch)。客户端按最短往返时间保留初始确认频率。超过 50 毫秒时，从应用数据包编号 1024 开始合并确认，其他路径从编号 128 开始。启用后最多累计 7 个需要确认的包，定时器采用最小往返时间的四分之一，限制在 1 至 8 毫秒。乱序包、捎带确认和对端确认请求沿用 Quinn 的处理。单独的 UDP 和游戏连接沿用默认策略。设计依据见 [RFC 9000 第 13.2.2 节](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2.2)。

## 构建

需要 Rust 1.91 或更新、Python 3.11 或更新、CMake、Ninja、libclang、C/C++ 工具链、curl、tar 和 patch。bindgen 找不到 libclang 时，设置 `LIBCLANG_PATH` 指向它的目录。Linux 静态构建另需 Zig 和目标的 Rust musl 组件。下载、构建和产物都放在 `target/chromium/`。不用下载 Chromium 源码树。

```sh
# macOS ARM64
python3.11 chromium/build.py --target mac-arm64

# Linux ARM64 和 x86-64，可从 macOS 交叉构建
rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl
python3.11 chromium/build.py --target linux-arm64
python3.11 chromium/build.py --target linux-x64
```

每个目标目录包含 `braidpath-chromium` 和 `LICENSES.txt`。分发时附带许可文件。Linux ARM64 静态文件可用于支持 64 位程序的路由器。

## 互通检查

在构建主机运行以下命令。将 `mac-arm64` 替换为相应的本机目标。第二项检查需要 OpenSSL，应用测试还需要 Git、支持 HTTP/2 的 curl 和 FFmpeg。

```sh
python3.11 chromium/build.py --test
make -C h3
export BRAIDPATH_BIN="$PWD/target/chromium/mac-arm64/braidpath-chromium"
export CADDY_BIN="$PWD/target/release/caddy"
python3.11 h3/check_chrome.py
python3.11 h3/check_apps.py --boringssl
python3.11 h3/check_transfer.py delay --boringssl
python3.11 h3/check_transfer.py capacity --boringssl
```

这些检查覆盖域名签发、信任和令牌拒绝、同端口网站、并行 TCP/UDP、半关闭、0-RTT 接受与拒绝、断点续传和带载交互。测试密钥、网关配置与运行记录只保存在本机。
