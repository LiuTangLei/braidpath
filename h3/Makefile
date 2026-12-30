# Build a single Caddy executable. The Rust archive is a link-time input only.
ROOT := $(abspath ..)
OUT := $(if $(CARGO_TARGET_DIR),$(abspath $(CARGO_TARGET_DIR)),$(ROOT)/target)/release
export CGO_ENABLED := 1
export CGO_LDFLAGS := -L$(OUT) $(CGO_LDFLAGS)

GOOS := $(shell go env GOOS)
ifneq ($(filter linux darwin,$(GOOS)),)
MODFILE := ../target/h3-quic-$(GOOS).mod
MODFLAGS := -modfile=$(MODFILE)
endif

.PHONY: caddy native test
caddy: native $(MODFILE)
	# Go's build cache does not track changes to the external Rust archive.
	# Link to a fresh path even when only Rust changed, then publish atomically.
	out="$(OUT)/caddy.$$$$" && \
	go build -mod=readonly $(MODFLAGS) -trimpath -ldflags='-s -w' -o "$$out" ./cmd/caddy && \
	mv "$$out" "$(OUT)/caddy"

native:
	cargo build --manifest-path native/Cargo.toml --release --locked

test: native $(MODFILE)
	test -z "$$(gofmt -l .)"
	go test -trimpath -mod=readonly $(MODFLAGS) -count=1 ./...
	go vet -trimpath -mod=readonly $(MODFLAGS) ./...

ifdef MODFILE
	go test -trimpath -mod=readonly $(MODFLAGS) -count=1 github.com/quic-go/quic-go github.com/quic-go/quic-go/http3 github.com/quic-go/quic-go/internal/udp github.com/quic-go/quic-go/internal/congestion

$(MODFILE): go.mod go.sum quic/prepare.sh quic/quic-go.patch quic/darwin.patch $(shell find quic/_quic -name '*.go')
	sh quic/prepare.sh
endif
