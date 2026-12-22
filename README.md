# BraidPath 1.0

[中文](README.zh.md) · [Runbook](docs/runtime.md) · [Transport](docs/architecture.md) · [Validation](docs/validation.md)

BraidPath carries local TCP and UDP applications to a chosen exit over one or more encrypted paths. Use a fixed target, a loopback SOCKS5 / HTTP CONNECT listener, or a mesh of peers that can relay ciphertext to the exit. One application TCP connection uses one target socket even when it traverses several paths.

[Download BraidPath 1.0.0](https://github.com/LiuTangLei/braidpath/releases/tag/v1.0.0) or build from source below. **1.0 is incompatible with 0.7.x.** Use 1.0 on both ends and every relay, generate fresh credentials, and keep separate state directories, binaries and ports when running alongside an existing installation.

| Mode | Behavior |
| --- | --- |
| Default | Share each route’s capacity across concurrent transfers. Prioritize short requests and stalled data, adjust the window from delivery and delay measurements, and protect fixed UDP according to loss. SOCKS UDP stays ordered per destination. |
| Game | Rank each direction separately, send the original immediately and race copies over independent routes when available. Stagger further copies as needed. Discard overdue work on admission and restrict TCP in flight. Use a separate Game listener per exit. |

TCP and UDP use independent QUIC connections. Both share the configured traffic ceilings. Real gains depend on route diversity, propagation delay, access capacity and endpoint load. The measurement tools report completion, goodput and latency together.

With one direct entrance, spare path slots can keep small exchanges moving while a transfer is busy. Multiple sockets can share a physical bottleneck. Copies and repair traffic cost bandwidth. Use `--paths 1` for one connection per exit, mode and traffic type.

## Build

Use Rust 1.88 or newer and a platform C toolchain.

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
