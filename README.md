# BraidPath

[Download](https://github.com/LiuTangLei/braidpath/releases/tag/v1.1.2) · [Release notes](docs/release-1.1.2.md) · [中文](README.zh.md) · [Runbook](docs/runtime.md) · [WebTransport](docs/webtransport.md) · [Transport](docs/architecture.md) · [Validation](docs/validation.md)

BraidPath carries local TCP and UDP applications to a chosen exit over one or more encrypted paths. Use a fixed target, a loopback SOCKS5 / HTTP CONNECT listener, or a mesh of peers that can relay ciphertext to the exit. One application TCP connection uses one target socket even when it traverses several paths.

The current stable version is [1.1.2](docs/release-1.1.2.md). This branch contains the [1.1.3 source candidate](docs/release-1.1.3.md). The commands below install the stable version.

## Install and test

Start with the standard binary. It includes a client, standalone server and mesh, and can connect to WebTransport gateways. Run the commands in an empty download directory as your regular user. The installer selects a native build and checks its SHA-256. A new installation leaves startup services and system proxy settings alone. Use your original install directory for upgrades.

**Linux, macOS and FreeBSD**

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

Look for three `OK` lines covering WebTransport, TCP and UDP. The test uses temporary credentials and random loopback ports and exits after checking both directions. To try the local proxy, run the printed `Start` and `In another terminal` commands in separate terminals. Set the application's proxy to `127.0.0.1:11080`.

[Checksums](https://github.com/LiuTangLei/braidpath/releases/download/v1.1.2/SHA256SUMS) · [Offline install](docs/runtime.md#构建与安装) · [Upgrade and remove](docs/runtime.md#升级与卸载) · [Migration from 1.0.1](docs/runtime.md#从-101-迁移与回退)

## Optional components

On Linux amd64, Linux arm64 and macOS arm64, choose either command in the Unix shell above. The gateway installs as `braidpath-caddy`, leaving any existing `caddy` alone. The handshake client installs as `braidpath-chromium`. They can share a prefix. Use matching releases for clients and gateways.

```sh
sh install.sh --version v1.1.2 --prefix "$bp" --component caddy
sh install.sh --version v1.1.2 --prefix "$bp" --component chromium
```

[Try WebTransport on loopback](docs/webtransport.md)

The [Caddy module](h3/README.md) adds WebTransport to selected sites. Caddy serves the website and terminates QUIC/TLS once per path. Run `make -C h3` to link the Rust data plane into a single Caddy executable. Go and Rust copy frames up to 4 KiB and share larger payloads without copying them across the language boundary. The build pins Caddy's experimental WebTransport API and includes an independently configurable NaiveProxy handler.

The optional [Chrome handshake client](chromium/README.md) uses the BoringSSL revision pinned by Chromium for WebTransport. Run `braidpath-chromium client --webtransport` as a single executable. Quinn handles QUIC, HTTP/3 and WebTransport stay in Rust, and no browser is installed or launched.

## Traffic modes

| Mode | Behavior |
| --- | --- |
| Default | Share each route’s capacity across concurrent transfers. Prioritize short requests and stalled data, adjust the window from delivery and delay measurements, and protect fixed UDP according to loss. SOCKS UDP stays ordered per destination. |
| Game | Rank each direction separately, send the original immediately and race copies over independent routes when available. Stagger further copies as needed. Discard overdue work on admission and restrict TCP in flight. Use a separate Game listener per exit. |

TCP and UDP use independent QUIC connections. Both share the configured traffic ceilings. Real gains depend on route diversity, propagation delay, access capacity and endpoint load. The measurement tools report completion, goodput and latency together.

With one direct entrance, spare path slots can keep small exchanges moving while a transfer is busy. Multiple sockets can share a physical bottleneck. Copies and repair traffic cost bandwidth. Use `--paths 1` for one connection per exit, mode and traffic type.

### Use two interfaces

On Linux and macOS, add one `--interface` per device to your `braidpath client` command. For example, use `--interface en0 --interface en1 --paths 2` with your actual device names. Check each `uplink` in the file written by `--stats-file` and compare one TCP transfer with each link alone. Two interfaces may share an upstream bottleneck. [Choose interfaces](docs/runtime.md#多网卡限速与诊断) · [Measure a single TCP connection](docs/validation.md#单条-tcp-连接的跨机聚合)

## Build from source

Use Rust 1.91 or newer and a platform C toolchain for the standard binary.

```sh
cargo build --release --locked
./target/release/braidpath self-test
```

For a local trial in the 1.1.3 candidate, run `./target/release/braidpath local-proxy --port 0`. Use the printed address in one app's SOCKS5 or HTTP CONNECT settings. Traffic exits on this computer. Press Ctrl+C to stop.

See the [runbook](docs/runtime.md) for standalone identities, multiple entrances and uplinks, joining peers, fixed TCP/UDP services, limits, local status and failure behavior. Run [validation](docs/validation.md) before evaluating a deployment.

Apache-2.0. See [NOTICE](NOTICE) and [CONTRIBUTING.md](CONTRIBUTING.md).
