package delegation

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func issuerRuntime(t *testing.T, c JWKSConfig) *Issuer {
	t.Helper()
	profile := configuration(t, time.Now())
	i, err := NewIssuer(IssuerConfig{Issuer: profile.Issuer, Claims: profile.Claims, JWKS: c})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := i.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return i
}
func issuerToken(t testing.TB, kid, issuer string) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "outgate-delegation+jwt", "kid": kid})
	fields := claims(time.Now())
	fields["iss"] = issuer
	payload, _ := json.Marshal(fields)
	return rawToken(t, header, payload)
}

func TestIssuerInitialBindingExclusiveKeysAndShutdown(t *testing.T) {
	var calls atomic.Int32
	_, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes(t, jwk(t)))
	})
	i := issuerRuntime(t, c)
	v := i.Verifier()
	signed := token(t, claims(time.Now()))
	if calls.Load() != 0 {
		t.Fatal("constructor performed I/O")
	}
	if _, err := i.Health(t.Context()); !errors.Is(err, ErrJWKSUnavailable) {
		t.Fatal("initial state was healthy")
	}
	if _, err := i.Verify(t.Context(), signed, "caller-service", "target-service"); err == nil || calls.Load() != 0 {
		t.Fatal("business request bootstrapped issuer")
	}
	if err := v.ReplaceKeys(configuration(t, time.Now()).Keys); !errors.Is(err, ErrConfig) {
		t.Fatal("managed keys can be overridden")
	}
	if err := i.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	until, err := i.Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(signed, "caller-service", "target-service", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := i.Verify(t.Context(), issuerToken(t, "issuer-1", "https://other.example"), "caller-service", "target-service"); err == nil || calls.Load() != 1 {
		t.Fatal("foreign issuer selected trusted keys or triggered fetch")
	}
	// Read-only checks never extend the installed snapshot.
	again, err := i.Health(t.Context())
	if err != nil || !again.Equal(until) {
		t.Fatal("health extended cache")
	}
	if err := i.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(signed, "caller-service", "target-service", time.Now()); err == nil {
		t.Fatal("borrowed verifier survived shutdown")
	}
	if _, err := i.Health(t.Context()); err == nil {
		t.Fatal("closed issuer healthy")
	}
	if err := i.Refresh(t.Context()); !errors.Is(err, ErrJWKSClosed) {
		t.Fatal("closed refresh accepted")
	}
}

func TestIssuerUnknownKidSharesRefreshBudgetAndReverifies(t *testing.T) {
	var calls atomic.Int32
	var rotate atomic.Bool
	_, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		entry := jwk(t)
		if rotate.Load() {
			entry["kid"] = "rotated"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes(t, entry))
	})
	i := issuerRuntime(t, c)
	if err := i.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	unknown := issuerToken(t, "rotated", "https://issuer.example")
	if _, err := i.Verify(t.Context(), unknown, "caller-service", "target-service"); !errors.Is(err, ErrJWKSRateLimited) || calls.Load() != 1 {
		t.Fatal("unknown kid bypassed shared gate", err)
	}
	rotate.Store(true)
	rearmJWKS(i.loader) // Explicit test-only admission seam; production always keeps30s.
	var successes atomic.Int32
	var wg sync.WaitGroup
	for n := 0; n < 20; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := i.Verify(t.Context(), unknown, "caller-service", "target-service")
			if err == nil {
				successes.Add(1)
			} else if !errors.Is(err, ErrJWKSRateLimited) && !errors.Is(err, ErrAssertion) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 2 || successes.Load() == 0 {
		t.Fatal("unknown kid refresh was queued, duplicated or did not reverify")
	}
	if _, err := i.Verifier().Verify(token(t, claims(time.Now())), "caller-service", "target-service", time.Now()); err == nil {
		t.Fatal("removed kid survived atomic rotation")
	}
	if _, err := i.Verify(t.Context(), unknown, "wrong-caller", "target-service"); err == nil || calls.Load() != 2 {
		t.Fatal("refresh skipped actor checks")
	}
}

func TestIssuerFailedRefreshCannotRenewOrResurrectExpiredCache(t *testing.T) {
	var fail atomic.Bool
	var calls atomic.Int32
	_, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if fail.Load() {
			http.Error(w, "private test detail", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes(t, jwk(t)))
	})
	i := issuerRuntime(t, c)
	if err := i.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	original, err := i.Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	rearmJWKS(i.loader)
	if err := i.Refresh(t.Context()); !errors.Is(err, ErrJWKSUnavailable) {
		t.Fatal("failed refresh accepted", err)
	}
	until, err := i.Health(t.Context())
	if err != nil || !until.Equal(original) {
		t.Fatal("failed refresh changed usable cache")
	}
	signed := token(t, claims(time.Now()))
	if _, err := i.Verify(t.Context(), signed, "caller-service", "target-service"); err != nil {
		t.Fatal("usable cached key rejected", err)
	}
	// Expire only the installed test snapshot, without shortening loader policy.
	i.verifier.mu.Lock()
	i.verifier.keys.ValidUntil = time.Now().Add(-time.Second)
	i.verifier.mu.Unlock()
	if _, err := i.Health(t.Context()); err == nil {
		t.Fatal("expired key health allowed")
	}
	rearmJWKS(i.loader)
	if _, err := i.Verify(t.Context(), issuerToken(t, "unknown", "https://issuer.example"), "caller-service", "target-service"); err == nil || calls.Load() != 2 {
		t.Fatal("expired state triggered opportunistic recovery")
	}
}

func TestIssuerRunLifecycleAndScheduledRefresh(t *testing.T) {
	fetched := make(chan struct{}, 8)
	var rotate atomic.Bool
	_, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		entry := jwk(t)
		if rotate.Load() {
			entry["kid"] = "rotated"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes(t, entry))
		fetched <- struct{}{}
	})
	i := issuerRuntime(t, c)
	i.interval = 10 * time.Millisecond // Test-only scheduler seam; constructor enforces>=30s.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- i.Run(ctx) }()
	select {
	case <-fetched:
	case <-time.After(time.Second):
		t.Fatal("Run did not bootstrap")
	}
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := i.Health(t.Context()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("initial publication missing")
		}
		time.Sleep(time.Millisecond)
	}
	if err := i.Run(t.Context()); !errors.Is(err, ErrIssuerStarted) {
		t.Fatal("second loop started")
	}
	rotate.Store(true)
	rearmJWKS(i.loader)
	select {
	case <-fetched:
	case <-time.After(time.Second):
		t.Fatal("scheduled refresh did not run")
	}
	for {
		if _, err := i.Verifier().Verify(issuerToken(t, "rotated", "https://issuer.example"), "caller-service", "target-service", time.Now()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("scheduled keys not published")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not join")
	}
	if _, err := i.Health(t.Context()); err == nil {
		t.Fatal("Run cancellation left a usable borrowed verifier")
	}
}

func TestIssuerShutdownFencesBeforeBlockedBodyCleanup(t *testing.T) {
	server, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes(t, jwk(t)))
	})
	i := issuerRuntime(t, c)
	if err := i.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	rearmJWKS(i.loader)
	i.loader.client.Transport = jwksRoundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, TLS: &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{server.Certificate()}}}, Body: &jwksBlockedClose{Reader: bytes.NewReader(jwksBytes(t, jwk(t))), entered: entered, release: release}}, nil
	})
	result := make(chan error, 1)
	go func() { result <- i.Refresh(t.Context()) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("body Close not reached")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := i.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("Shutdown lost actual owner", err)
	}
	if _, err := i.Verifier().Verify(token(t, claims(time.Now())), "caller-service", "target-service", time.Now()); err == nil {
		t.Fatal("shutdown did not fence borrowed verifier immediately")
	}
	i.mu.Lock()
	active := i.active
	i.mu.Unlock()
	if !active {
		t.Fatal("publication owner freed before cleanup")
	}
	close(release)
	select {
	case err := <-result:
		if !errors.Is(err, ErrJWKSUnavailable) {
			t.Fatal("late refresh escaped fence", err)
		}
	case <-time.After(time.Second):
		t.Fatal("refresh did not join")
	}
	if err := i.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestIssuerConfigAndExpiredContext(t *testing.T) {
	_, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes(t, jwk(t)))
	})
	profile := configuration(t, time.Now())
	for _, interval := range []time.Duration{time.Second, 3 * time.Minute, -time.Second} {
		if _, err := NewIssuer(IssuerConfig{Issuer: profile.Issuer, Claims: profile.Claims, JWKS: c, Interval: interval}); !errors.Is(err, ErrConfig) {
			t.Fatal("invalid interval accepted")
		}
	}
	i := issuerRuntime(t, c)
	if err := i.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	expired := jwksLateTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Second)}
	if _, err := i.Verify(expired, token(t, claims(time.Now())), "caller-service", "target-service"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired context verified")
	}
	if _, err := i.Health(expired); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired context healthy")
	}
	if err := i.Refresh(expired); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired context refreshed")
	}
}

func TestIssuerInitialRunFailureIsTerminal(t *testing.T) {
	var calls atomic.Int32
	_, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); http.Error(w, "private test detail", 503) })
	i := issuerRuntime(t, c)
	if err := i.Run(t.Context()); !errors.Is(err, ErrJWKSUnavailable) {
		t.Fatal("initial failure became ready", err)
	}
	if _, err := i.Health(t.Context()); err == nil {
		t.Fatal("failed bootstrap healthy")
	}
	if err := i.Refresh(t.Context()); !errors.Is(err, ErrJWKSClosed) || calls.Load() != 1 {
		t.Fatal("terminal bootstrap restarted implicitly")
	}
}

func TestIssuerPeriodicFailureRetainsOriginalExpiry(t *testing.T) {
	var fail atomic.Bool
	failed := make(chan struct{}, 1)
	_, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "error", 503)
			failed <- struct{}{}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes(t, jwk(t)))
	})
	i := issuerRuntime(t, c)
	if err := i.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	until, err := i.Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	i.interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fail.Store(true)
	rearmJWKS(i.loader)
	result := make(chan error, 1)
	go func() { result <- i.Run(ctx) }()
	select {
	case <-failed:
	case <-time.After(time.Second):
		t.Fatal("periodic attempt missing")
	}
	again, err := i.Health(t.Context())
	if err != nil || !again.Equal(until) {
		t.Fatal("periodic failure altered usable cache", err)
	}
	cancel()
	select {
	case <-result:
	case <-time.After(time.Second):
		t.Fatal("loop did not stop")
	}
}

func TestIssuerPublicationRechecksDeadlineAfterVerifierContention(t *testing.T) {
	server, c := jwksServer(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected native fetch") })
	c.Timeout = 50 * time.Millisecond
	i := issuerRuntime(t, c)
	entered := make(chan struct{})
	i.loader.client.Transport = jwksRoundTrip(func(r *http.Request) (*http.Response, error) {
		close(entered)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, TLS: &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{server.Certificate()}}}, Body: io.NopCloser(bytes.NewReader(jwksBytes(t, jwk(t))))}, nil
	})
	i.verifier.mu.Lock()
	result := make(chan error, 1)
	go func() { result <- i.Refresh(t.Context()) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		i.verifier.mu.Unlock()
		t.Fatal("refresh missing")
	}
	time.Sleep(100 * time.Millisecond)
	i.verifier.mu.Unlock()
	select {
	case err := <-result:
		if !errors.Is(err, ErrJWKSUnavailable) {
			t.Fatal("publication crossed absolute request deadline", err)
		}
	case <-time.After(time.Second):
		t.Fatal("publication stuck")
	}
	if _, err := i.Health(t.Context()); err == nil {
		t.Fatal("late keys became healthy")
	}
}

func TestIssuerUntrustedHintsCannotTriggerRefresh(t *testing.T) {
	var calls atomic.Int32
	_, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes(t, jwk(t)))
	})
	i := issuerRuntime(t, c)
	if err := i.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"foreign_issuer", "audience", "actor", "algorithm", "type", "crit", "b64", "duplicate_header", "malformed"} {
		t.Run(fault, func(t *testing.T) {
			header := map[string]any{"alg": "RS256", "typ": "outgate-delegation+jwt", "kid": "unknown", "jku": "https://untrusted.invalid/keys"}
			fields := claims(time.Now())
			switch fault {
			case "foreign_issuer":
				fields["iss"] = "https://foreign.example"
			case "audience":
				fields["aud"] = "other"
			case "actor":
				fields["act"] = map[string]string{"sub": "other"}
			case "algorithm":
				header["alg"] = "HS256"
			case "type":
				header["typ"] = "JWT"
			case "crit":
				header["crit"] = []string{"extension"}
			case "b64":
				header["b64"] = true
			}
			h, _ := json.Marshal(header)
			p, _ := json.Marshal(fields)
			if fault == "duplicate_header" {
				h = []byte(`{"alg":"RS256","alg":"HS256","typ":"outgate-delegation+jwt","kid":"unknown"}`)
			}
			signed := rawToken(t, h, p)
			if fault == "malformed" {
				signed = "not.a.jwt.extra"
			}
			if _, err := i.Verify(t.Context(), signed, "caller-service", "target-service"); !errors.Is(err, ErrAssertion) || calls.Load() != 1 {
				t.Fatal("untrusted hint reached refresh", err)
			}
		})
	}
}

func FuzzIssuerUnknownKey(f *testing.F) {
	v, err := New(configuration(f, time.Now()))
	if err != nil {
		f.Fatal(err)
	}
	i := &Issuer{verifier: v}
	f.Add(issuerToken(f, "unknown", "https://issuer.example"))
	f.Add("not.a.jwt.extra")
	f.Fuzz(func(t *testing.T, token string) { _ = i.unknownKey(token, "caller-service", "target-service") })
}

func TestIssuerRunCancelFencesCachedKeysBeforeBlockedCloseReturns(t *testing.T) {
	server, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes(t, jwk(t)))
	})
	i := issuerRuntime(t, c)
	if err := i.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	i.loader.client.Transport = jwksRoundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, TLS: &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{server.Certificate()}}}, Body: &jwksBlockedClose{Reader: bytes.NewReader(jwksBytes(t, jwk(t))), entered: entered, release: release}}, nil
	})
	i.interval = 10 * time.Millisecond
	rearmJWKS(i.loader)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- i.Run(ctx) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("periodic Close not reached")
	}
	cancel()
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := i.Health(t.Context()); err != nil {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("Run cancellation left cached keys usable during blocked cleanup")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-result:
		t.Fatal("Run released blocked owner")
	default:
	}
	close(release)
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not join actual owner")
	}
}
