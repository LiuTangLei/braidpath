# BraidPath 1.0

[中文](README.zh.md) · [Runbook](docs/runtime.md) · [Transport](docs/architecture.md) · [Validation](docs/validation.md)

BraidPath carries local TCP and UDP applications to a chosen exit over one or more encrypted paths. Use a fixed target, a loopback SOCKS5 / HTTP CONNECT listener, or a mesh of peers that can relay ciphertext to the exit. One application TCP connection uses one target socket even when it traverses several paths.

This tree contains the 1.0 implementation. Build from source for evaluation. Both ends and every relay need the new protocol and fresh credentials. Use separate state directories, binaries and ports when testing beside an existing installation.

| Mode | Behavior |
| --- | --- |
| Default | Stripe reliable data across paths. Use delay and delivered service to control the sending window. Protect fixed UDP with adaptive erasure coding. Order SOCKS UDP separately for each destination. |
| Game | Send UDP immediately, stagger redundant copies, and discard overdue work on admission. Limit TCP in flight to prioritize small exchanges. Use a separate Game listener for each selected exit. |

TCP and UDP use independent QUIC connections. Both share the configured traffic ceilings. Real gains depend on route diversity, propagation delay, access capacity and endpoint load. The measurement tools report completion, goodput and latency together.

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
