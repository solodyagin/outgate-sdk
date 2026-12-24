package delivery

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/httpsig"
)

func TestPublicWebSocketOwnsSessionAfterHandlerReturns(t *testing.T) {
	cfg := renewalHandlerConfig(t, setupAt(t, httpsig.Gateway, false, time.Now()))
	pool, err := NewSecurityRenewal(RenewalOptions{MaxActive: 3, MaxPerPublicSession: 1, Interval: 25 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Bool
	var firstChecks atomic.Int32
	renewed := make(chan struct{})
	cfg.Public = &PublicConfig{
		Authorize: func(context.Context, *tls.ConnectionState, httpsig.Request) (Binding, time.Time, error) {
			return Binding{Target: "api", Version: "1.0.0", Instance: "api-1", Prefix: "/api"}, time.Now().Add(2 * time.Second), nil
		},
		Session: &PublicSessionConfig{
			Paths:          []string{"/api/events"},
			WebSocketPaths: []string{"/api/socket"},
			Renewal:        pool,
			Authenticate: func(r *http.Request) error {
				sid, jti, ok := strings.Cut(r.Header.Get("Authorization"), "/")
				if !ok {
					return ErrDelivery
				}
				return BindUserSession(r.Context(), delegation.Identity{
					Issuer: "https://issuer.example", Subject: "user", Actor: "browser", Target: "api",
					KeyID: "access", SessionID: sid, TokenID: jti, ExpiresAt: time.Now().Add(time.Minute),
				})
			},
			CheckUser: func(_ context.Context, id delegation.Identity) (time.Time, error) {
				if revoked.Load() && id.SessionID == "first" {
					return time.Time{}, ErrForbidden
				}
				if id.SessionID == "first" && id.TokenID == "one" && firstChecks.Add(1) == 2 {
					close(renewed)
				}
				return time.Now().Add(time.Second), nil
			},
		},
	}
	// Observe the application result after its handshake handler returns.
	returned := make(chan net.Conn, 8)
	h, err := NewManagedHandler(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn := acceptTestWebSocket(t, w, r)
		if conn != nil {
			returned <- conn
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	client, origin := renewalNativeClient(t, h, "http1")
	open := func(path, token string, upgrade bool, status int) (net.Conn, *bufio.Reader) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", token)
		if upgrade {
			req.Header.Set("Connection", "keep-alive, Upgrade")
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Sec-WebSocket-Version", "13")
			req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		}
		dialer := tls.Dialer{Config: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conn, err := dialer.DialContext(ctx, "tcp", req.URL.Host)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := req.Write(conn); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		response, err := http.ReadResponse(reader, req)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != status {
			t.Fatalf("%s received %d, want %d", path, response.StatusCode, status)
		}
		if status == http.StatusSwitchingProtocols && response.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
			t.Fatal("invalid WebSocket handshake")
		}
		if status == http.StatusTooManyRequests && response.Header.Get("Retry-After") != "1" {
			t.Fatal("missing session quota retry hint")
		}
		if status != http.StatusSwitchingProtocols {
			_ = response.Body.Close()
			_ = conn.Close()
		}
		return conn, reader
	}
	waitReturn := func() net.Conn {
		t.Helper()
		select {
		case conn := <-returned:
			t.Cleanup(func() { _ = conn.Close() })
			return conn
		case <-time.After(5 * time.Second):
			t.Fatal("application handler did not finish")
			return nil
		}
	}

	open("/api/socket", "", true, http.StatusUnauthorized)
	open("/api/socket", "first/one", false, http.StatusForbidden)
	firstClient, _ := open("/api/socket", "first/one", true, http.StatusSwitchingProtocols)
	first := waitReturn()
	select {
	case <-renewed:
	case <-time.After(5 * time.Second):
		t.Fatal("session checks stopped after the handler returned")
	}
	open("/api/socket", "first/two", true, http.StatusTooManyRequests)
	open("/api/events", "first/two", false, http.StatusTooManyRequests)
	_, otherReader := open("/api/socket", "other/one", true, http.StatusSwitchingProtocols)
	other := waitReturn()
	if got := pool.Active(); got != 2 {
		t.Fatalf("active reservations after application return = %d, want 2", got)
	}

	if err := firstClient.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("peer closure = %v, want EOF", err)
	}
	waitForWebSocketReservations(t, pool, 1)
	_, firstReader := open("/api/socket", "first/three", true, http.StatusSwitchingProtocols)
	waitReturn()

	drain, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	if err := h.Shutdown(drain); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("shutdown with two open connections = %v", err)
	}
	stop()
	revoked.Store(true)
	_, err = firstReader.ReadByte()
	var netErr net.Error
	if err == nil || errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatalf("revoked WebSocket did not close: %v", err)
	}
	waitForWebSocketReservations(t, pool, 1)
	frame := []byte{0x81, 2, 'o', 'k'}
	if _, err := other.Write(frame); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(frame))
	if _, err := io.ReadFull(otherReader, got); err != nil || string(got) != string(frame) {
		t.Fatalf("other session frame = %q, %v", got, err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := h.Shutdown(ctx); err != nil || pool.Active() != 0 {
		t.Fatalf("shutdown after close = %v, active reservations = %d", err, pool.Active())
	}
}

// The fixture uses the RFC example key and response to exercise a real upgrade
// over TLS while leaving application framing and transport routing out of the test.
func acceptTestWebSocket(t *testing.T, w http.ResponseWriter, r *http.Request) net.Conn {
	t.Helper()
	if _, ok := PublicUserSession(r.Context()); !ok {
		t.Error("application handler has no authenticated session")
		w.WriteHeader(http.StatusInternalServerError)
		return nil
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		t.Error(err)
		return nil
	}
	_, err = fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
	if err == nil {
		err = rw.Flush()
	}
	if err != nil {
		_ = conn.Close()
		t.Error(err)
		return nil
	}
	return conn
}

func waitForWebSocketReservations(t *testing.T, pool *SecurityRenewal, want int) {
	t.Helper()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for pool.Active() != want {
		select {
		case <-timeout.C:
			t.Fatalf("active reservations = %d, want %d", pool.Active(), want)
		case <-tick.C:
		}
	}
}
