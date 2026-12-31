// The loopback site and its CA are created by check_web.py.
package shared

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

func TestSharedConnection(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(file string) []byte {
		b, err := os.ReadFile(filepath.Join(os.Getenv("TEST_SITE"), file))
		check(err)
		return b
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(read("cert.pem")) {
		t.Fatal("invalid test CA")
	}
	port := os.Getenv("TEST_PORT")
	origin := "https://localhost:" + port
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	tr := &webtransport.Transport{}
	defer tr.Close()
	q, err := quic.DialAddr(ctx, "127.0.0.1:"+port, &tls.Config{
		RootCAs: roots, ServerName: "localhost", NextProtos: []string{"h3"},
	}, &quic.Config{
		EnableDatagrams: true, EnableStreamResetPartialDelivery: true, RequireStreamCreditRelease: true,
		MaxStreamReceiveWindow: 256 << 10, InitialStreamReceiveWindow: 128 << 10,
	})
	check(err)
	defer q.CloseWithError(0, "done")
	// ClientConn cannot redial, so a disconnected website cannot pass.
	c, err := tr.NewClientConn(q)
	check(err)
	request := func(method, path string, body io.Reader, status int, want []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, origin+path, body)
		check(err)
		resp, err := c.RoundTrip(req)
		check(err)
		got, err := io.ReadAll(resp.Body)
		check(err)
		check(resp.Body.Close())
		if resp.StatusCode != status || !bytes.Equal(got, want) {
			t.Fatalf("%s %s returned %d with %d bytes", method, path, resp.StatusCode, len(got))
		}
	}
	site := func(phase string) {
		t.Log(phase)
		request("GET", "/transport", nil, 200, []byte("home"))
		body := bytes.Repeat([]byte(phase), 16*1024)
		request("POST", "/api/check", bytes.NewReader(body), 201, body)
	}
	dial := func(token string) (*http.Response, *webtransport.Session, error) {
		h := make(http.Header)
		h.Set("Origin", origin)
		h.Set("Authorization", "Bearer "+token)
		h.Set("Bp-Admission", `"QualifyGame"`)
		return c.Dial(ctx, origin+"/transport", h)
	}
	reply := func(s *webtransport.Session) []byte {
		r, err := s.AcceptUniStream(ctx)
		check(err)
		b, err := io.ReadAll(io.LimitReader(r, 4096))
		check(err)
		return b
	}
	site("before")
	resp, s, err := dial("invalid")
	if err == nil || s != nil || resp == nil || resp.StatusCode != 404 {
		t.Fatal("invalid token was not rejected with 404")
	}
	check(resp.Body.Close())
	site("after invalid token")
	token := strings.TrimSpace(string(read("token")))
	qualify := func() *webtransport.Session {
		_, s, err := dial(token)
		check(err)
		if string(reply(s)) != `"Qualified"` {
			t.Fatal("qualification failed")
		}
		return s
	}
	// Advance the HTTP Datagram quarter stream ID past one-byte varints.
	for range 64 {
		request("GET", "/transport", nil, 200, []byte("home"))
	}
	s = qualify()
	site("active")
	// Without session-level flow control the second CONNECT must be
	// rejected. Finish the first admission *after* that rejection.
	_, second, err := dial(token)
	if second != nil || !errors.Is(err, &http3.Error{Remote: true, ErrorCode: http3.ErrCodeRequestRejected}) {
		t.Fatalf("expected H3_REQUEST_REJECTED, got %v", err)
	}
	site("after concurrent session refusal")
	var group [16]byte
	_, err = rand.Read(group[:])
	check(err)
	w, err := s.OpenUniStreamSync(ctx)
	check(err)
	check(json.NewEncoder(w).Encode(map[string]any{
		"Attach": map[string]any{"group": group, "game": true, "route": 0, "standby": false},
	}))
	check(w.Close())
	var result struct{ Attached *struct{} }
	check(json.Unmarshal(reply(s), &result))
	if result.Attached == nil {
		t.Fatal("original session failed to attach")
	}
	site("attached")
	// Hold more than a stream window unread. Both the next site request
	// and the attached tunnel must make progress on this same connection.
	large := bytes.Repeat([]byte("download"), 128<<10)
	req, err := http.NewRequestWithContext(ctx, "POST", origin+"/api/check", bytes.NewReader(large))
	check(err)
	held, err := c.RoundTrip(req)
	check(err)
	defer held.Body.Close()
	if held.StatusCode != http.StatusCreated {
		t.Fatalf("shared POST returned %d", held.StatusCode)
	}
	// Send a BraidPath direction pulse. The reply echoes the send timestamp.
	const pulse, replyPulse = 7, 8
	var probe [17]byte
	probe[0], probe[8] = pulse, 93
	check(s.SendDatagram(probe[:]))
	request("GET", "/transport", nil, 200, []byte("home"))
	for {
		data, err := s.ReceiveDatagram(ctx)
		check(err)
		if len(data) == len(probe) && data[0] == replyPulse && bytes.Equal(data[1:9], probe[1:9]) {
			break
		}
	}
	got, err := io.ReadAll(held.Body)
	check(err)
	if !bytes.Equal(got, large) {
		t.Fatalf("paused response changed, got %d bytes", len(got))
	}
	site("after datagram")
	check(s.CloseWithError(0, "done"))
	site("closed")
	s = qualify()
	site("reopened")
	check(s.CloseWithError(0, "done"))
	site("after")
}
