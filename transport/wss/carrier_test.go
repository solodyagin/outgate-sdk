package wss

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/solodyagin/outgate-sdk/internal/quictest"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-sdk/wssstate"
)

const testCredential = "grant.test-secret"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("WSS operation did not complete")
		var zero T
		return zero
	}
}

type wssFixture struct {
	url        string
	clientTLS  *tls.Config
	admissions atomic.Int64
	register   v1.Register
	accepted   chan *Carrier
}

func startFixture(t *testing.T) *wssFixture {
	t.Helper()
	client, server := quictest.TLS(t, true, "http/1.1")
	register, ack := quictest.Fixtures(t, true)
	register.ReadinessCheckConfigured = false
	ack.Readiness.Required = false
	f := &wssFixture{clientTLS: client, register: register, accepted: make(chan *Carrier, 1)}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		carrier, err := Accept(w, r, "", func(_ context.Context, state tls.ConnectionState, credential string) error {
			if credential != testCredential || len(state.VerifiedChains) == 0 {
				return errors.New("rejected")
			}
			return nil
		}, func(_ context.Context, _ tls.ConnectionState, credential string, got v1.Register) (v1.RegisterAck, error) {
			f.admissions.Add(1)
			if credential != testCredential || got.InstanceID != register.InstanceID {
				return v1.RegisterAck{}, &Rejection{Nack: v1.RegisterNack{
					Type: "register_nack", Code: "auth_failed", Detail: "registration rejected",
				}}
			}
			return ack, nil
		})
		if err == nil {
			f.accepted <- carrier
		}
	}))
	s.TLS = server
	s.StartTLS()
	t.Cleanup(s.Close)
	f.url = "wss:" + strings.TrimPrefix(s.URL, "https:")
	return f
}

func openPair(t *testing.T) (service, gateway *Carrier) {
	t.Helper()
	f := startFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	service, err := Dial(ctx, f.url, f.clientTLS, testCredential, f.register)
	must(t, err)
	gateway = await(t, f.accepted)
	t.Cleanup(func() { _ = service.Close(); _ = gateway.Close() })
	return service, gateway
}

func TestRejectsCredentialBeforeUpgrade(t *testing.T) {
	f := startFixture(t)
	dialer := websocket.Dialer{TLSClientConfig: f.clientTLS, Subprotocols: []string{Subprotocol}}
	for _, header := range []http.Header{
		{},
		{"Authorization": {"Bearer grant.wrong"}},
		{"Authorization": {"Bearer " + testCredential}, "Origin": {"https://example.test"}},
	} {
		_, resp, err := dialer.DialContext(t.Context(), f.url+"/tunnel", header)
		if err == nil || resp == nil {
			t.Fatalf("expected HTTP rejection, got %v, %v", resp, err)
		}
		_ = resp.Body.Close()
		want := http.StatusUnauthorized
		if header.Get("Origin") != "" {
			want = http.StatusBadRequest
		}
		if resp.StatusCode != want || f.admissions.Load() != 0 {
			t.Fatalf("status=%d registrations=%d", resp.StatusCode, f.admissions.Load())
		}
	}
}

func TestRegistrationAndWireFrames(t *testing.T) {
	service, gateway := openPair(t)
	_, ack := gateway.Registration()
	if ack.CredentialExpiresAt == nil || gateway.conn.Subprotocol() != Subprotocol {
		t.Fatal("missing authenticated registration or subprotocol")
	}
	must(t, service.Send(v1.Chunk{Kind: v1.WebSocketFromHandler, StreamID: 1, Payload: []byte("abc")}))
	message, err := gateway.Receive()
	must(t, err)
	if chunk, ok := message.(v1.Chunk); !ok || chunk.Kind != v1.WebSocketFromHandler || chunk.StreamID != 1 || string(chunk.Payload) != "abc" {
		t.Fatalf("unexpected chunk %#v", message)
	}
	must(t, gateway.Send(v1.Drain{Type: "drain", CommandID: 1, DeadlineMS: 2000, Code: "shutdown"}))
	message, err = service.Receive()
	must(t, err)
	if drain, ok := message.(v1.Drain); !ok || drain.CommandID != 1 {
		t.Fatalf("unexpected message %#v", message)
	}
	gateway.Revoke()
	_, err = service.Receive()
	if !websocket.IsCloseError(err, 4003) {
		t.Fatalf("expected security close, got %v", err)
	}
}

func TestOversizedControlClosesCarrier(t *testing.T) {
	service, gateway := openPair(t)
	gateway.limits.MaxControlBytes = 32
	must(t, writeFrame(service.conn, websocket.TextMessage, []byte(strings.Repeat(" ", 33))))
	if _, err := gateway.Receive(); !errors.Is(err, v1.ErrProtocol) {
		t.Fatalf("unexpected receive result: %v", err)
	}
	await(t, gateway.Done())
}

func TestSessionDrainFencesNewStreams(t *testing.T) {
	service, gateway := openPair(t)
	gatewayEvents := make(chan any, 8)
	serviceEvents := make(chan any, 8)
	report := func(events chan<- any) func(any, wssstate.Effect) {
		return func(message any, _ wssstate.Effect) { events <- message }
	}
	deadline := time.Now().Add(5 * time.Second)
	g, err := Bind(gateway, sessionstate.Gateway, deadline, report(gatewayEvents))
	must(t, err)
	s, err := Bind(service, sessionstate.Service, deadline, report(serviceEvents))
	must(t, err)
	defer func() { _ = s.Close(); _ = g.Close(); await(t, s.Done()); await(t, g.Done()) }()
	_, err = s.Send(v1.InstanceStatus{Type: "instance_status", Sequence: 1, Ready: true, Code: "ready", ObservedAt: time.Now().Unix()})
	must(t, err)
	await(t, gatewayEvents)
	open := v1.WebSocketOpen{Type: "websocket_open", StreamID: 1, Method: http.MethodGet, Host: "application.test",
		RawRequestURI: "/ws", Headers: []v1.Header{{"upgrade", "websocket"}, {"connection", "Upgrade"}}, FromHandlerCredit: 64}
	_, err = g.Send(open)
	must(t, err)
	await(t, serviceEvents)
	_, err = s.Send(v1.WebSocketOpenAck{Type: "websocket_open_ack", StreamID: 1, ToHandlerCredit: 64})
	must(t, err)
	await(t, gatewayEvents)
	_, err = s.Send(v1.Drain{Type: "drain", CommandID: 1, DeadlineMS: 300, Code: "shutdown"})
	must(t, err)
	await(t, gatewayEvents)
	await(t, serviceEvents)
	open.StreamID = 2
	if _, err := g.Send(open); !errors.Is(err, sessionstate.ErrState) {
		t.Fatalf("new WebSocket was not fenced: %v", err)
	}
	_, err = s.Send(v1.Chunk{Kind: v1.WebSocketFromHandler, StreamID: 1, Payload: []byte("still open")})
	must(t, err)
	if got := await(t, gatewayEvents).(v1.Chunk); string(got.Payload) != "still open" {
		t.Fatalf("active WebSocket changed: %v", got)
	}
	await(t, s.Done())
	await(t, g.Done())
	if g.Snapshot().Streams.Active != 0 || s.Snapshot().Streams.Active != 0 {
		t.Fatal("drain left live wire stream state")
	}
}

func TestApplicationTraffic(t *testing.T) {
	service, gateway := openPair(t)
	webSocket := websocket.Upgrader{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/socket" {
			conn, err := webSocket.Upgrade(w, req, nil)
			if err == nil {
				go func() {
					defer conn.Close()
					kind, data, err := conn.ReadMessage()
					if err == nil {
						_ = conn.WriteMessage(kind, data)
					}
				}()
			}
			return
		}
		_, _ = io.Copy(w, req.Body)
	})
	deadline := time.Now().Add(5 * time.Second)
	g, err := NewMux(gateway, sessionstate.Gateway, deadline, nil)
	must(t, err)
	s, err := NewMux(service, sessionstate.Service, deadline, handler)
	must(t, err)
	defer func() { s.Close(); g.Close(); s.Wait(); g.Wait() }()
	must(t, s.PublishStatus())
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	for g.Snapshot().Phase != sessionstate.Ready {
		if ctx.Err() != nil {
			t.Fatal("route did not become ready")
		}
		time.Sleep(time.Millisecond)
	}
	payload := strings.Repeat("abc", 40000)
	req, err := http.NewRequestWithContext(ctx, "POST", "https://test/echo?q=%2f", strings.NewReader(payload))
	must(t, err)
	response, err := g.RoundTrip(req)
	must(t, err)
	data, err := io.ReadAll(response.Body)
	must(t, err)
	must(t, response.Body.Close())
	if response.StatusCode != 200 || string(data) != payload {
		t.Fatalf("echo status=%d, bytes=%d", response.StatusCode, len(data))
	}
	req, err = http.NewRequestWithContext(ctx, "GET", "https://test/socket", nil)
	must(t, err)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Version", "13")
	response, err = g.RoundTripWebSocket(req)
	must(t, err)
	if response.StatusCode != 101 {
		t.Fatalf("inner status was %d", response.StatusCode)
	}
	conn := response.Body.(io.ReadWriteCloser)
	// FIN, text, masked length 2, mask 0x01020304, opaque payload "OK".
	_, err = conn.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'O' ^ 1, 'K' ^ 2})
	must(t, err)
	data = make([]byte, 4)
	_, err = io.ReadFull(conn, data)
	must(t, err)
	if string(data) != "\x81\x02OK" {
		t.Fatalf("echo frame: %x", data)
	}
	must(t, conn.Close())
}

func TestDialReportsUpgradeRefusal(t *testing.T) {
	for _, code := range []int{http.StatusSwitchingProtocols, http.StatusOK, http.StatusTemporaryRedirect,
		http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			clientTLS, serverTLS := quictest.TLS(t, true, "http/1.1")
			register, _ := quictest.Fixtures(t, true)
			var attempts atomic.Int64
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				if r.URL.Path != "/tunnel" || r.Header.Get("Authorization") != "Bearer "+testCredential {
					t.Error("unexpected upgrade request")
				}
				w.Header().Set("Location", "/must-not-follow")
				w.Header().Set("X-Test-Detail", "fixture-private-detail")
				w.WriteHeader(code)
				if code != http.StatusSwitchingProtocols {
					_, _ = io.WriteString(w, "fixture-private-detail")
				}
			}))
			server.TLS = serverTLS
			server.StartTLS()
			defer server.Close()

			endpoint := "wss:" + strings.TrimPrefix(server.URL, "https:")
			carrier, err := Dial(t.Context(), endpoint, clientTLS, testCredential, register)
			if carrier != nil {
				_ = carrier.Close()
				t.Fatal("refusal opened a carrier")
			}
			if !errors.Is(err, websocket.ErrBadHandshake) || strings.Contains(err.Error(), "fixture-private-detail") || attempts.Load() != 1 {
				t.Fatalf("unexpected handshake result: %v, attempts=%d", err, attempts.Load())
			}
			var refused *UpgradeError
			if code == http.StatusSwitchingProtocols {
				if errors.As(err, &refused) {
					t.Fatal("malformed 101 exposed as a valid HTTP refusal")
				}
			} else if !errors.As(err, &refused) || refused.StatusCode != code || refused.HTTPStatusCode() != code {
				t.Fatalf("got %v, want HTTP status %d", err, code)
			}
		})
	}
}
