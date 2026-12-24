package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-sdk/transport/quichttp"
)

func TestPublicWebSocketSessionOverReverseQUICConnect(t *testing.T) {
	const path = "/api/v2/socket"
	const rawURI = path + "?tag=%2f&tag=one"
	const serverFrame = "\x81\x02ok"
	const clientFrame = "\x81\x82\x01\x02\x03\x04\x69\x6b"
	env := dialEnv(t)
	env.config.Register.PathMode = "preserve"
	env.config.Register.RewriteMountHeaders = false
	_, accepted := listen(t, env)
	pool, err := delivery.NewSecurityRenewal(delivery.RenewalOptions{MaxActive: 3, MaxPerPublicSession: 1, Interval: 25 * time.Millisecond})
	must(t, err)
	verifier, err := delivery.New(delivery.Config{Leg: httpsig.Gateway})
	must(t, err)
	var revoked atomic.Bool
	var firstChecks atomic.Int32
	renewed := make(chan struct{})
	cfg := delivery.HandlerConfig{
		Verifier: verifier, NativeExpiry: true, ReplayStore: &testDeliveryReplay{}, ReplayNamespace: "public-websocket",
		Prepare: func(context.Context, *tls.ConnectionState, httpsig.Request) (delivery.Key, delivery.Binding, error) {
			return delivery.Key{}, delivery.Binding{}, delivery.ErrDelivery
		},
		Authorize: func(context.Context, httpsig.Request, delivery.Verified) (time.Time, error) {
			return time.Time{}, delivery.ErrForbidden
		},
		Public: &delivery.PublicConfig{
			Authorize: func(_ context.Context, peer *tls.ConnectionState, meta httpsig.Request) (delivery.Binding, time.Time, error) {
				if peer == nil || len(peer.VerifiedChains) == 0 || meta.RawURI != rawURI || meta.Authority != "public.example.test" {
					return delivery.Binding{}, time.Time{}, delivery.ErrForbidden
				}
				reg := env.config.Register
				return delivery.Binding{Target: reg.ServiceID, Instance: reg.InstanceID, Version: reg.Version, Prefix: "/api/v2"}, time.Now().Add(time.Second), nil
			},
			Session: &delivery.PublicSessionConfig{
				WebSocketPaths: []string{path}, Renewal: pool,
				Authenticate: func(r *http.Request) error {
					sid, token, ok := strings.Cut(r.Header.Get("Authorization"), "/")
					if !ok {
						return delivery.ErrDelivery
					}
					return delivery.BindUserSession(r.Context(), delegation.Identity{
						Issuer: "https://issuer.example", Subject: "user", Actor: "browser", Target: env.config.Register.ServiceID,
						KeyID: "access", SessionID: sid, TokenID: token, ExpiresAt: time.Now().Add(time.Minute),
					})
				},
				CheckUser: func(_ context.Context, id delegation.Identity) (time.Time, error) {
					if revoked.Load() && id.SessionID == "first" {
						return time.Time{}, delivery.ErrForbidden
					}
					if id.TokenID == "initial" && firstChecks.Add(1) == 2 {
						close(renewed)
					}
					return time.Now().Add(time.Second), nil
				},
			},
		},
	}
	type hijacked struct {
		conn net.Conn
		rw   *bufio.ReadWriter
	}
	opened := make(chan hijacked, 3)
	manager, err := New(Config{QUIC: &env.config, IncomingDelivery: &cfg, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, bound := delivery.PublicUserSession(r.Context())
		if !bound || r.Proto != "HTTP/1.1" || r.RequestURI != rawURI || r.Header.Get("X-Tunnel-Request-Id") != "" {
			t.Error("virtual request lost its authenticated HTTP/1.1 metadata")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		// Send an application frame with the handshake to exercise buffered reads.
		_, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
			"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n" + serverFrame)
		if err == nil {
			err = rw.Flush()
		}
		if err != nil {
			_ = conn.Close()
			t.Error(err)
			return
		}
		opened <- hijacked{conn, rw}
	})})
	must(t, err)
	running := run(t, manager, t.Context())
	t.Cleanup(func() { manager.Revoke(); _ = await(t, running) })
	peer := await(t, accepted)
	must(t, peer.err)
	receive(t, peer.carrier, "status")
	must(t, manager.WaitReady(t.Context()))
	gateway, err := quichttp.NewGateway(peer.carrier)
	must(t, err)
	t.Cleanup(func() { _ = gateway.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	request := func(token string, status int) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://public.example.test"+rawURI, nil)
		must(t, err)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		req.Header.Set("Authorization", token)
		req.Header.Set("X-Tunnel-Request-Id", "untrusted")
		response, err := gateway.RoundTripWebSocket(req)
		must(t, err)
		t.Cleanup(func() { _ = response.Body.Close() })
		if response.StatusCode != status {
			t.Fatalf("inner status = %d, want %d", response.StatusCode, status)
		}
		return response
	}
	readFrame := func(r io.Reader, want string) {
		t.Helper()
		data := make([]byte, len(want))
		_, err := io.ReadFull(r, data)
		must(t, err)
		if string(data) != want {
			t.Fatalf("frame = %q, want %q", data, want)
		}
	}

	denied := request("", http.StatusUnauthorized)
	if body, err := io.ReadAll(denied.Body); err != nil || len(body) == 0 {
		t.Fatalf("inner rejection body = %q, %v", body, err)
	}
	first := request("first/initial", http.StatusSwitchingProtocols)
	readFrame(first.Body, serverFrame)
	_ = await(t, opened)
	await(t, renewed)
	quota := request("first/new-token", http.StatusTooManyRequests)
	if quota.Header.Get("Retry-After") != "1" {
		t.Fatal("inner quota response lost Retry-After")
	}
	must(t, quota.Body.Close())
	other := request("other/token", http.StatusSwitchingProtocols)
	readFrame(other.Body, serverFrame)
	otherSide := await(t, opened)
	if got := pool.Active(); got != 2 {
		t.Fatalf("active sessions = %d, want 2", got)
	}
	must(t, first.Body.Close())
	eventually(t, func() bool { return pool.Active() == 1 })
	reopened := request("first/reopened", http.StatusSwitchingProtocols)
	readFrame(reopened.Body, serverFrame)
	_ = await(t, opened)
	revoked.Store(true)
	_, err = reopened.Body.Read(make([]byte, 1))
	var reset *quic.StreamError
	if !errors.As(err, &reset) || !reset.Remote || reset.ErrorCode != quic.StreamErrorCode(http3.ErrCodeRequestCanceled) {
		t.Fatalf("revoked connection read = %v, want a remote stream reset", err)
	}
	eventually(t, func() bool { return pool.Active() == 1 })

	channel := other.Body.(interface {
		io.Writer
		CloseWrite() error
	})
	_, err = io.WriteString(channel, clientFrame)
	must(t, err)
	must(t, channel.CloseWrite())
	readFrame(otherSide.rw, clientFrame)
	if _, err := otherSide.rw.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("inner read after FIN = %v", err)
	}
	_, err = io.WriteString(otherSide.conn, serverFrame)
	must(t, err)
	must(t, otherSide.conn.Close())
	readFrame(other.Body, serverFrame)
	if _, err := other.Body.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("response after closing remaining direction = %v", err)
	}
	eventually(t, func() bool { return pool.Active() == 0 })
}
