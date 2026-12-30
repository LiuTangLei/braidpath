#!/usr/bin/env bash
# Run from the repository root after installing the requested Rust target.
set -euo pipefail

case "$1" in
  linux-amd64) arch=x86_64 ;;
  linux-arm64) arch=aarch64 ;;
  *) echo "Expected linux-amd64 or linux-arm64" >&2; exit 2 ;;
esac

# chromium/build.py supplies the Zig toolchain wrappers for this exact target.
target="$arch-unknown-linux-musl"
tools="$PWD/target/chromium/$arch-linux-musl"
export "CC_${target//-/_}=$tools/cc" "AR_${target//-/_}=$tools/ar"
cargo build --manifest-path h3/native/Cargo.toml --locked --release --target "$target"
libdir="$(rustc --target "$target" --print target-libdir)/self-contained"
archive="${CARGO_TARGET_DIR:-$PWD/target}/$target/release"
out="$PWD/target/$1"
mkdir -p "$out"
cd h3
export GOOS=linux GOARCH="${1#linux-}" CGO_ENABLED=1 CC="$tools/cc"
make ../target/h3-quic-linux.mod
export CGO_LDFLAGS="-L$archive -L$libdir -lunwind"
go build -trimpath -mod=readonly -modfile=../target/h3-quic-linux.mod \
    -ldflags='-s -w -linkmode external -extldflags "-static"' \
    -o "$out/caddy.$$" ./cmd/caddy
mv "$out/caddy.$$" "$out/caddy"
