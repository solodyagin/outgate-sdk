package delivery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/httpsig"
)

func TestManagedIssuerContextIncomingRotation(t *testing.T) {
	var calls atomic.Int32
	var rotate atomic.Bool
	key := issuer(t).PublicKey
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		kid := "old"
		if rotate.Load() {
			kid = "issuer-1"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid, "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	f := setupAt(t, httpsig.Gateway, true, time.Now())
	source, err := delegation.NewIssuer(delegation.IssuerConfig{Issuer: "https://issuer.example", Claims: delegation.ClaimMap{UserID: "sub", Roles: "roles", SessionID: "sid", Attributes: map[string]string{"tenant_id": "tenant_id"}}, JWKS: delegation.JWKSConfig{URL: server.URL, Roots: roots}})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Shutdown(context.Background())
	cfg := f.config
	cfg.JWT = nil
	cfg.Issuer = source
	v, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{Leg: httpsig.Gateway, JWT: f.config.JWT, Issuer: source}); !errors.Is(err, ErrDelivery) {
		t.Fatal("conflicting authorities accepted")
	}
	signed := f.signed(t, f.request)
	if _, err := v.VerifyContext(t.Context(), signed, f.key, f.binding); err == nil || calls.Load() != 0 {
		t.Fatal("request bootstrapped issuer", err)
	}
	started := time.Now()
	if err := source.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	rotate.Store(true)
	if _, err := v.VerifyContext(t.Context(), signed, f.key, f.binding); err == nil || calls.Load() != 1 {
		t.Fatal("shared refresh gate bypassed", err)
	}
	// Exercise the real production gate rather than changing private loader state.
	timer := time.NewTimer(time.Until(started.Add(31 * time.Second)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if _, err := v.Verify(signed, f.key, f.binding, time.Now()); err == nil || calls.Load() != 1 {
		t.Fatal("local Verify performed I/O", err)
	}
	badBinding := f.binding
	badBinding.Instance = "foreign"
	for _, bad := range []struct {
		request httpsig.Request
		binding Binding
	}{
		{set(signed, "x-user-id", "mallory"), f.binding}, {signed, badBinding},
	} {
		if _, err := v.VerifyContext(t.Context(), bad.request, f.key, bad.binding); err == nil || calls.Load() != 1 {
			t.Fatal("unauthenticated request fetched keys", err)
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := v.VerifyContext(canceled, signed, f.key, f.binding); err == nil || calls.Load() != 1 {
		t.Fatal("canceled request fetched keys")
	}
	// The recipient handler must use its admission context, reserve only after
	// verification/authorization, and dispatch exactly once with verified identity.
	var authorized, reserved, dispatched int
	h, err := NewHandler(HandlerConfig{Verifier: v, ReplayNamespace: "instance-1",
		Prepare: func(context.Context, *tls.ConnectionState, httpsig.Request) (Key, Binding, error) {
			return f.key, f.binding, nil
		},
		Authorize: func(ctx context.Context, _ httpsig.Request, got Verified) (time.Time, error) {
			if _, ok := got.Identity(); !ok || ctx.Err() != nil {
				t.Fatal("missing current identity")
			}
			authorized++
			return time.Now().Add(time.Second), nil
		},
		ReplayStore: replayFunc(func(context.Context, httpsig.Reservation) error { reserved++; return nil }),
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verified, _, ok := FromContext(r.Context())
		user, has := verified.User()
		if !ok || !has || user.ID != "alice" {
			t.Fatal("missing trusted user")
		}
		dispatched++
		w.WriteHeader(http.StatusNoContent)
	}))
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	h.ServeHTTP(response, inboundHTTP(t, f))
	if response.Code != http.StatusNoContent || calls.Load() != 2 || authorized != 1 || reserved != 1 || dispatched != 1 {
		t.Fatalf("rotation/dispatch: status=%d fetch=%d authorize=%d replay=%d dispatch=%d", response.Code, calls.Load(), authorized, reserved, dispatched)
	}
	// Full local claim/header equality is still required after refresh.
	mismatch := f.signed(t, set(f.request, "x-user-id", "mallory"))
	if _, err := v.VerifyContext(t.Context(), mismatch, f.key, f.binding); err == nil || calls.Load() != 2 {
		t.Fatal("JWT/header mismatch accepted")
	}
	if err := source.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyContext(t.Context(), signed, f.key, f.binding); err == nil || calls.Load() != 2 {
		t.Fatal("closed issuer allowed request")
	}
}

type expiredDeliveryContext struct{ context.Context }

func (expiredDeliveryContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }

func TestVerifyContextCancellationAndStaticCompatibility(t *testing.T) {
	for _, leg := range []string{httpsig.Call, httpsig.Gateway} {
		for _, user := range []bool{false, true} {
			f := setupAt(t, leg, user, time.Now())
			signed := f.signed(t, f.request)
			if _, err := f.verifier.VerifyContext(t.Context(), signed, f.key, f.binding); err != nil {
				t.Fatal(err)
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			for _, ctx := range []context.Context{nil, canceled, expiredDeliveryContext{t.Context()}} {
				if _, err := f.verifier.VerifyContext(ctx, signed, f.key, f.binding); !errors.Is(err, ErrDelivery) {
					t.Fatal("invalid context accepted", err)
				}
			}
		}
	}
	var absent *Verifier
	if _, err := absent.VerifyContext(t.Context(), httpsig.Request{}, Key{}, Binding{}); !errors.Is(err, ErrDelivery) {
		t.Fatal(err)
	}
}
