package braidpath

import (
	"crypto/sha256"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestAdmission(t *testing.T) {
	token := strings.Repeat("x", 64)
	b := Handler{enabled: true, token: sha256.Sum256([]byte(token))}
	request := func() *http.Request {
		r := &http.Request{
			Method: http.MethodConnect, ProtoMajor: 3, Proto: "webtransport",
			Host: "SITE.test:443", URL: &url.URL{Path: "/transport"},
			TLS:    &tls.ConnectionState{HandshakeComplete: true, ServerName: "site.test"},
			Header: make(http.Header),
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Bp-Admission", `"QualifyGame"`)
		return r
	}
	if !b.authorized(request()) {
		t.Fatal("valid request refused")
	}
	for name, change := range map[string]func(*http.Request){
		"early data":          func(r *http.Request) { r.TLS.HandshakeComplete = false },
		"another origin":      func(r *http.Request) { r.Host = "other.test" },
		"no SNI":              func(r *http.Request) { r.TLS.ServerName = "" },
		"query":               func(r *http.Request) { r.URL.RawQuery = "key=value" },
		"bare question mark":  func(r *http.Request) { r.URL.ForceQuery = true },
		"duplicate auth":      func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+token) },
		"duplicate admission": func(r *http.Request) { r.Header.Add("Bp-Admission", "{}") },
		"invalid admission":   func(r *http.Request) { r.Header.Set("Bp-Admission", "{") },
		"oversize admission":  func(r *http.Request) { r.Header.Set("Bp-Admission", strings.Repeat(" ", 4096)+"{}") },
	} {
		t.Run(name, func(t *testing.T) {
			r := request()
			change(r)
			w := httptest.NewRecorder()
			next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
				t.Fatal("forwarded rejected credentials to website")
				return nil
			})
			if err := b.ServeHTTP(w, r, next); err != nil || w.Code != http.StatusNotFound {
				t.Fatalf("status %d, error %v", w.Code, err)
			}
		})
	}
}

func TestUnrelatedRequestsPassThrough(t *testing.T) {
	for _, r := range []*http.Request{
		{Method: http.MethodGet, ProtoMajor: 3, URL: &url.URL{Path: "/transport"}},
		{Method: http.MethodConnect, ProtoMajor: 2, Proto: "HTTP/2.0"},
		{Method: http.MethodConnect, ProtoMajor: 3, Proto: "HTTP/3.0"},
		{Method: http.MethodConnect, ProtoMajor: 3, Proto: "webtransport", URL: &url.URL{Path: "/other"}},
		{Method: http.MethodConnect, ProtoMajor: 3, Proto: "webtransport", URL: &url.URL{Path: "/transport", RawPath: "/%74ransport"}},
	} {
		w := httptest.NewRecorder()
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			w.WriteHeader(http.StatusNoContent)
			return nil
		})
		if err := new(Handler).ServeHTTP(w, r, next); err != nil || w.Code != http.StatusNoContent {
			t.Fatalf("intercepted %s %s %v", r.Method, r.Proto, r.URL)
		}
	}
}
