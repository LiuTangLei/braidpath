# BraidPath 1.1.0

The [Caddy module](h3/README.md) adds WebTransport to selected sites. Caddy serves the website and terminates QUIC/TLS once per path. Run `make -C h3` to link the Rust data plane into a single Caddy executable. Go and Rust copy frames up to 4 KiB and share larger payloads without copying them across the language boundary. The build pins Caddy's experimental WebTransport API and includes an independently configurable NaiveProxy handler.

The optional [Chrome handshake client](chromium/README.md) uses the BoringSSL revision pinned by Chromium for WebTransport. Run `braidpath-chromium client --webtransport` as a single executable. Quinn handles QUIC, HTTP/3 and WebTransport stay in Rust, and no browser is installed or launched.

[1.1.0 release notes (中文)](docs/release-1.1.0.md) · [WebTransport quick start](docs/webtransport.md) · [中文](README.zh.md) · [Runbook](docs/runtime.md) · [Transport](docs/architecture.md) · [Validation](docs/validation.md)

BraidPath carries local TCP and UDP applications to a chosen exit over one or more encrypted paths. Use a fixed target, a loopback SOCKS5 / HTTP CONNECT listener, or a mesh of peers that can relay ciphertext to the exit. One application TCP connection uses one target socket even when it traverses several paths.

[Version 1.0.1](https://github.com/LiuTangLei/braidpath/releases/tag/v1.0.1) uses native QUIC. Use the same 1.1 build on the client, gateway and any mesh peers. On short WebTransport paths, the default TCP mode adjusts download credit to the measured delivery rate and can send a small request over both a reliable stream and a datagram. The receiver delivers each record once. Keep binaries, state and ports separate when running both versions.

| Mode | Behavior |
| --- | --- |
| Default | Share each route’s capacity across concurrent transfers. Prioritize short requests and stalled data, adjust the window from delivery and delay measurements, and protect fixed UDP according to loss. SOCKS UDP stays ordered per destination. |
| Game | Rank each direction separately, send the original immediately and race copies over independent routes when available. Stagger further copies as needed. Discard overdue work on admission and restrict TCP in flight. Use a separate Game listener per exit. |

TCP and UDP use independent QUIC connections. Both share the configured traffic ceilings. Real gains depend on route diversity, propagation delay, access capacity and endpoint load. The measurement tools report completion, goodput and latency together.

With one direct entrance, spare path slots can keep small exchanges moving while a transfer is busy. Multiple sockets can share a physical bottleneck. Copies and repair traffic cost bandwidth. Use `--paths 1` for one connection per exit, mode and traffic type.

## Build

Use Rust 1.91 or newer and a platform C toolchain.

```sh
cargo build --release --locked
./target/release/braidpath --version
./target/release/braidpath --help
```

## Local mesh with two traffic modes

Start the exit in one terminal and the proxy in another. By default the exit only permits public unicast proxy destinations. Keep the generated keys private.

```sh
./target/release/braidpath mesh-server --dir local/node-a --id a \
  --listen 127.0.0.1:7443 --advertise 127.0.0.1:7443 --proxy
```

```sh
./target/release/braidpath proxy-client --connect 127.0.0.1:7443 \
  --connection-key local/node-a/client-key.json --dir local/client \
  --exit a --game-exit a --stats-file local/client.json
```

Use port 1080 for ordinary applications and 1090 for games. Both listeners bind to loopback. Choose SOCKS5 for UDP. HTTP CONNECT tunnels TCP only.

See the [runbook](docs/runtime.md) for standalone identities, multiple entrances and uplinks, joining peers, fixed TCP/UDP services, limits, local status, failure behavior and installation. Run [validation](docs/validation.md) before evaluating a deployment.

Apache-2.0. See [NOTICE](NOTICE) and [CONTRIBUTING.md](CONTRIBUTING.md).
