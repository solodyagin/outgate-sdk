package client

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate-sdk/transport/quichttp"
)

func TestPublicUserSessionRevocationOverReverseHTTP3(t *testing.T) {
	const path = "/api/v2/events"
	const issuer = "https://issuer.example"
	const event = "data: alive\n\n"
	e := dialEnv(t)
	e.config.Register.PathMode = "preserve"
	e.config.Register.RewriteMountHeaders = false
	_, accepted := listen(t, e)
	storeConfig := revocation.SQLiteConfig{Path: filepath.Join(t.TempDir(), "sessions.db"), ServiceID: e.config.Register.ServiceID,
		Epoch: [32]byte{1}, Capacity: 32, MaxBatch: 16}
	must(t, revocation.InitializeSQLite(t.Context(), storeConfig))
	store, err := revocation.OpenSQLite(t.Context(), storeConfig)
	must(t, err)
	t.Cleanup(func() { must(t, store.Close()) })
	now := time.Now()
	must(t, store.Apply(t.Context(), revocation.Update{Epoch: storeConfig.Epoch, Full: true, Cursor: 1,
		ObservedAt: now, ValidUntil: now.Add(25 * time.Second)}))

	pool, err := delivery.NewSecurityRenewal(delivery.RenewalOptions{MaxActive: 2, Interval: 100 * time.Millisecond, Timeout: 500 * time.Millisecond})
	must(t, err)
	verifier, err := delivery.New(delivery.Config{Leg: httpsig.Gateway})
	must(t, err)
	var dispatches, checked atomic.Int32
	session := &delivery.PublicSessionConfig{
		Paths: []string{path}, Renewal: pool,
		Authenticate: func(r *http.Request) error {
			// Fixture authentication stands in for the application's verified JWT.
			var sid string
			lifetime := 15 * time.Second
			switch r.Header.Get("Authorization") {
			case "Bearer fixture-one":
				sid = "one"
			case "Bearer fixture-two":
				sid = "two"
			case "Bearer fixture-expiring":
				sid = "expiring"
				lifetime = 300 * time.Millisecond
			default:
				return delivery.ErrDelivery
			}
			return delivery.BindUserSession(r.Context(), delegation.Identity{
				Issuer: issuer, Subject: "subject-" + sid, Actor: "browser", Target: storeConfig.ServiceID,
				KeyID: "test-key", SessionID: sid, TokenID: "token-" + sid, ExpiresAt: time.Now().Add(lifetime),
			})
		},
		CheckUser: func(ctx context.Context, id delegation.Identity) (time.Time, error) {
			checked.Add(1)
			until, err := store.CheckUser(ctx, id)
			if errors.Is(err, revocation.ErrRevoked) {
				err = delivery.ErrForbidden
			}
			return until, err
		},
	}
	incoming := delivery.HandlerConfig{
		Verifier: verifier, NativeExpiry: true, ReplayStore: &testDeliveryReplay{}, ReplayNamespace: "browser-sse",
		Public: &delivery.PublicConfig{
			Authorize: func(_ context.Context, peer *tls.ConnectionState, meta httpsig.Request) (delivery.Binding, time.Time, error) {
				if len(peer.VerifiedChains) == 0 || meta.RawURI != path {
					return delivery.Binding{}, time.Time{}, delivery.ErrForbidden
				}
				r := e.config.Register
				return delivery.Binding{Target: r.ServiceID, Instance: r.InstanceID, Version: r.Version, Prefix: "/api/v2"}, time.Now().Add(time.Second), nil
			},
			Session: session,
		},
		Prepare: func(context.Context, *tls.ConnectionState, httpsig.Request) (delivery.Key, delivery.Binding, error) {
			return delivery.Key{}, delivery.Binding{}, delivery.ErrDelivery
		},
		Authorize: func(context.Context, httpsig.Request, delivery.Verified) (time.Time, error) {
			return time.Time{}, delivery.ErrForbidden
		},
	}
	c, err := New(Config{QUIC: &e.config, IncomingDelivery: &incoming, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, bound := delivery.PublicUserSession(r.Context())
		_, _, external := delivery.PublicFromContext(r.Context())
		_, signed := CallerServiceFromContext(r.Context())
		if !bound || !external || signed || id.Issuer != issuer || id.SessionID == "" {
			t.Error("stream lost its browser session binding")
			http.Error(w, "session required", http.StatusForbidden)
			return
		}
		dispatches.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := http.NewResponseController(w)
		ticker := time.NewTicker(60 * time.Millisecond)
		defer ticker.Stop()
		for {
			if _, err := io.WriteString(w, event); err != nil || flusher.Flush() != nil {
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
			}
		}
	})})
	must(t, err)
	session.Paths[0] = "/mutated"
	session.Authenticate = nil
	running := run(t, c, t.Context())
	t.Cleanup(func() { c.Revoke(); _ = await(t, running) })
	peer := await(t, accepted)
	must(t, peer.err)
	receive(t, peer.carrier, "status")
	must(t, c.WaitReady(t.Context()))
	gateway, err := quichttp.NewGateway(peer.carrier)
	must(t, err)
	t.Cleanup(func() { _ = gateway.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	request := func(token, marker string, body io.Reader, want int) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://public.example.test"+path, body)
		must(t, err)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if marker != "" {
			r.Header.Set("X-Outgate-Caller-Service", marker)
		}
		response, err := gateway.RoundTrip(r)
		must(t, err)
		if response.StatusCode != want {
			t.Fatalf("got %d want %d", response.StatusCode, want)
		}
		return response
	}
	must(t, request("", "", nil, 401).Body.Close())
	must(t, request("fixture-one", "unverified", nil, 401).Body.Close())
	must(t, request("fixture-one", "", strings.NewReader("nonempty"), 403).Body.Close())
	must(t, request("fixture-one", "", io.LimitReader(strings.NewReader("unannounced"), 11), 403).Body.Close())
	first := request("fixture-one", "", nil, 200)
	defer first.Body.Close()
	sibling := request("fixture-two", "", nil, 200)
	defer sibling.Body.Close()
	must(t, request("fixture-two", "", nil, 429).Body.Close())

	readEvent := func(stream *http.Response) {
		t.Helper()
		data := make([]byte, len(event))
		_, err := io.ReadFull(stream.Body, data)
		must(t, err)
		if string(data) != event {
			t.Fatalf("unexpected SSE event %q", data)
		}
	}
	deadline := time.Now().Add(1100 * time.Millisecond)
	for {
		readEvent(first)
		readEvent(sibling)
		if !time.Now().Before(deadline) {
			break
		}
	}
	now = time.Now()
	must(t, store.Apply(t.Context(), revocation.Update{
		Epoch: storeConfig.Epoch, BaseCursor: 1, Cursor: 2, ObservedAt: now, ValidUntil: now.Add(25 * time.Second),
		Entries: []revocation.Entry{{Kind: "sid", Issuer: issuer, Value: "one", ExpiresAt: now.Add(time.Minute)}},
	}))
	expectReset := func(response *http.Response) {
		t.Helper()
		_, err := io.Copy(io.Discard, response.Body)
		var reset *quic.StreamError
		if !errors.As(err, &reset) || !reset.Remote || reset.ErrorCode != quic.StreamErrorCode(http3.ErrCodeRequestCanceled) {
			t.Fatalf("expected a native peer stream reset, got %v", err)
		}
	}
	expectReset(first)
	readEvent(sibling)
	must(t, request("fixture-one", "", nil, 403).Body.Close())
	expiring := request("fixture-expiring", "", nil, 200)
	defer expiring.Body.Close()
	readEvent(expiring)
	expectReset(expiring)
	readEvent(sibling)
	if err := store.Apply(t.Context(), revocation.Update{Gap: true}); !errors.Is(err, revocation.ErrConfig) {
		t.Fatalf("expected a full synchronization requirement, got %v", err)
	}
	expectReset(sibling)
	for deadline := time.Now().Add(time.Second); pool.Active() > 0; {
		if !time.Now().Before(deadline) {
			t.Fatal("stream reservations survived native cleanup")
		}
		time.Sleep(time.Millisecond)
	}
	if dispatches.Load() != 3 || checked.Load() <= 3 {
		t.Fatal("native requests were retried, dispatched without authority or never renewed")
	}
}
