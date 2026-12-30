#!/bin/sh
# Run from h3. Keep all generated files outside the source and Go module cache.
set -eu
module=github.com/quic-go/quic-go
version=v0.66.0
test "$(go list -mod=readonly -m -f '{{.Version}}' "$module")" = "$version" || {
    echo "Review the packet hooks for the new quic-go version" >&2
    exit 1
}
go mod download "$module"
src=$(go list -mod=readonly -m -f '{{.Dir}}' "$module")
test -f "$src/connection.go"
os=$(go env GOOS)
dst=../target/h3-quic-go-$version-$os
mkdir -p "$dst"
# Stage just the dependency and our socket tests. Leave its test-only
# dependencies out of the application's go.mod and go.sum.
rsync -rc --exclude='*_test.go' "$src/" "$dst/"
chmod -R u+w "$dst"
patch -s -f -F 0 -p1 -d "$dst" < quic/quic-go.patch
if [ "$os" = darwin ]; then
    patch -s -f -F 0 -p1 -d "$dst" < quic/darwin.patch
fi
cp -R quic/_quic/. "$dst/"
cp go.sum "../target/h3-quic-$os.sum"
{
    cat go.mod
    printf '\nreplace %s => %s\n' "$module" "$dst"
} > "../target/h3-quic-$os.mod"
