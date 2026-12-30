// Package braidpath adds a site-scoped WebTransport handler to Caddy.
// Caddy owns the HTTP/3 listener, TLS identities, and the QUIC connection.
package braidpath

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("braidpath", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("braidpath", httpcaddyfile.Before, "basic_auth")
}

type Handler struct {
	TokenFile string `json:"token_file"`
	Services
	token   [32]byte
	enabled bool
	log     *zap.Logger
}

type Services struct {
	Target            string `json:"target,omitempty"`
	TCPTarget         string `json:"tcp_target,omitempty"`
	Proxy             bool   `json:"proxy,omitempty"`
	ProxyAllowPrivate bool   `json:"proxy_allow_private,omitempty"`
	MaxRateBPS        uint64 `json:"max_rate_bps,omitempty"`
}

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.braidpath", New: func() caddy.Module { return new(Handler) }}
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var b Handler
	return &b, b.UnmarshalCaddyfile(h.Dispenser)
}

func (b *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	seen := map[string]bool{}
	for n := d.Nesting(); d.NextBlock(n); {
		key := d.Val()
		if seen[key] {
			return d.Errf("duplicate braidpath option %s", key)
		}
		seen[key] = true
		switch key {
		case "proxy":
			b.Proxy = true
		case "proxy_allow_private":
			b.ProxyAllowPrivate = true
		case "token_file", "target", "tcp_target", "max_rate_bps":
			if !d.NextArg() {
				return d.ArgErr()
			}
			switch key {
			case "token_file":
				b.TokenFile = d.Val()
			case "target":
				b.Target = d.Val()
			case "tcp_target":
				b.TCPTarget = d.Val()
			case "max_rate_bps":
				rate, err := strconv.ParseUint(d.Val(), 10, 64)
				if err != nil || rate < 8000 {
					return d.Err("max_rate_bps must be at least 8000")
				}
				b.MaxRateBPS = rate
			}
		default:
			return d.Errf("unknown braidpath option %s", key)
		}
		if d.NextArg() {
			return d.ArgErr()
		}
	}
	return b.validate()
}

func (b *Handler) validate() error {
	if b.TokenFile == "" {
		return errors.New("braidpath requires token_file")
	}
	if b.Target == "" && b.TCPTarget == "" && !b.Proxy {
		return errors.New("braidpath requires target, tcp_target or proxy")
	}
	if b.ProxyAllowPrivate && !b.Proxy {
		return errors.New("proxy_allow_private requires proxy")
	}
	if b.MaxRateBPS != 0 && b.MaxRateBPS < 8000 {
		return errors.New("max_rate_bps must be at least 8000")
	}
	for _, addr := range []string{b.Target, b.TCPTarget} {
		if addr == "" {
			continue
		}
		v, err := netip.ParseAddrPort(addr)
		if err != nil || v.Port() == 0 {
			return fmt.Errorf("invalid braidpath target %q", addr)
		}
	}
	return nil
}

// An unavailable credential revokes new sessions without preventing a website
// from starting. Caddy never serializes the credential in its JSON config.
func (b *Handler) Provision(ctx caddy.Context) error {
	if err := b.validate(); err != nil {
		return err
	}
	b.log = ctx.Logger()
	b.enabled = false
	f, err := os.Open(b.TokenFile)
	if err == nil {
		defer f.Close()
		var buf []byte
		buf, err = io.ReadAll(io.LimitReader(f, 1025))
		token := bytes.TrimSpace(buf)
		if err == nil && len(buf) <= 1024 && len(token) >= 32 && len(token) <= 256 {
			b.token = sha256.Sum256(token)
			b.enabled = true
			return nil
		}
	}
	b.log.Warn("braidpath disabled: cannot load a valid token", zap.String("file", b.TokenFile))
	return nil
}

func (b *Handler) authorized(r *http.Request) bool {
	if !b.enabled || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.ServerName == "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("Bp-Admission")) != 1 {
		return false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !strings.EqualFold(host, r.TLS.ServerName) {
		return false
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	sum := sha256.Sum256([]byte(token))
	if !ok || subtle.ConstantTimeCompare(sum[:], b.token[:]) != 1 {
		return false
	}
	admission := r.Header.Get("Bp-Admission")
	return len(admission) <= 4096 && json.Valid([]byte(admission))
}

type wtWriter interface {
	http.ResponseWriter
	http3.Settingser
	http3.HTTPStreamer
}

type closer struct{ *webtransport.Session }

func (c closer) Close() error { return c.CloseWithError(0, "gateway stopping") }

func (b *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if r.Method != http.MethodConnect || r.ProtoMajor != 3 ||
		(r.Proto != "webtransport" && r.Proto != "webtransport-h3") || r.URL.EscapedPath() != "/transport" {
		return next.ServeHTTP(w, r)
	}
	if !b.authorized(r) {
		http.NotFound(w, r)
		return nil
	}
	server, _ := r.Context().Value(caddyhttp.ServerCtxKey).(*caddyhttp.Server)
	if server == nil {
		return caddyhttp.Error(http.StatusServiceUnavailable, errors.New("no Caddy HTTP server"))
	}
	wt, _ := server.WebTransportServer().(*webtransport.Server)
	raw, ok := caddyhttp.UnwrapResponseWriterAs[wtWriter](w)
	if wt == nil || !ok {
		return caddyhttp.Error(http.StatusServiceUnavailable, errors.New("braidpath requires servers { webtransport } and HTTP/3"))
	}
	sess, err := wt.Upgrade(raw, r)
	if err != nil {
		return caddyhttp.Error(http.StatusBadRequest, err)
	}
	unregister := server.RegisterWebTransportSession(closer{sess})
	defer unregister()
	defer sess.CloseWithError(0, "path ended")
	caddyhttp.RecordHijackedStatus(w, http.StatusOK)
	state := sess.SessionState().ConnectionState
	b.log.Debug("BraidPath WebTransport admission", zap.String("alpn", state.TLS.NegotiatedProtocol),
		zap.Bool("resumed", state.TLS.DidResume), zap.Bool("zero_rtt", state.Used0RTT))

	// A credential or service change cannot join the previous groups.
	key := site{strings.ToLower(r.TLS.ServerName), sess.LocalAddr().String(), b.token, b.Services}
	value, _, err := gateways.LoadOrNew(key, func() (caddy.Destructor, error) {
		return newGateway(key.Services)
	})
	if err != nil {
		b.log.Error("cannot initialize BraidPath", zap.Error(err))
		return nil
	}
	defer gateways.Delete(key)
	value.(*gateway).serve(sess, []byte(r.Header.Get("Bp-Admission")), raw)
	return nil
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
