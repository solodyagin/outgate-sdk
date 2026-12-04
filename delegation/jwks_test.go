package delegation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

func jwk(t testing.TB) map[string]any {
	t.Helper()
	return map[string]any{"kty": "RSA", "kid": "issuer-1", "alg": "RS256", "use": "sig", "key_ops": []string{"verify"}, "n": base64.RawURLEncoding.EncodeToString(key(t).N.Bytes()), "e": "AQAB"}
}
func jwksBytes(t testing.TB, entries ...map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"keys": entries})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func jwksServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, JWKSConfig) {
	t.Helper()
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return server, JWKSConfig{URL: server.URL + "/keys.json", Roots: roots}
}
func loader(t *testing.T, c JWKSConfig) *JWKSLoader {
	t.Helper()
	l, err := NewJWKSLoader(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := l.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return l
}
func rearmJWKS(l *JWKSLoader) { l.mu.Lock(); l.nextAttempt = time.Time{}; l.mu.Unlock() }

func TestJWKSAuthenticatedFetchAndVerifierOwnership(t *testing.T) {
	var calls atomic.Int32
	_, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.RequestURI() != "/keys.json" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected request")
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_, _ = w.Write(jwksBytes(t, jwk(t)))
	})
	l := loader(t, c)
	if calls.Load() != 0 {
		t.Fatal("constructor performed I/O")
	}
	before := time.Now()
	snapshot, err := l.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.LoadedAt.Before(before) || snapshot.ValidUntil.Sub(snapshot.LoadedAt) > 5*time.Minute {
		t.Fatal("unbounded cache lease")
	}
	cfg := configuration(t, time.Now())
	cfg.Keys = snapshot
	verifier, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Keys["issuer-1"].N.SetInt64(3)
	signed := token(t, claims(time.Now()))
	if _, err := verifier.Verify(signed, "caller-service", "target-service", time.Now()); err != nil {
		t.Fatal("fetched public key failed", err)
	}
	if _, err := l.Load(t.Context()); !errors.Is(err, ErrJWKSRateLimited) || calls.Load() != 1 {
		t.Fatal("refresh flood escaped gate")
	}
	l.mu.Lock()
	next := l.nextAttempt
	l.mu.Unlock()
	if next.Before(before.Add(30 * time.Second)) {
		t.Fatal("30s refresh budget shortened")
	}
	// Verify is local, including unknown kid: untrusted headers cannot fetch URLs.
	raw, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "outgate-delegation+jwt", "kid": "unknown", "jku": "https://untrusted.invalid/private"})
	payload, _ := json.Marshal(claims(time.Now()))
	if _, err := verifier.Verify(rawToken(t, raw, payload), "caller-service", "target-service", time.Now()); err == nil || calls.Load() != 1 {
		t.Fatal("unknown key triggered fetch or allow")
	}
}

func TestJWKSFailureNeverRenewsInstalledKeysAndRotationIsExplicit(t *testing.T) {
	var fail atomic.Bool
	var retired atomic.Bool
	_, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "private test detail", 503)
			return
		}
		entry := jwk(t)
		if retired.Load() {
			entry["kid"] = "new-key"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes(t, entry))
	})
	l := loader(t, c)
	snapshot, err := l.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	cfg := configuration(t, time.Now())
	cfg.Keys = snapshot
	v, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	rearmJWKS(l)
	if got, err := l.Load(t.Context()); !errors.Is(err, ErrJWKSUnavailable) || len(got.Keys) != 0 || strings.Contains(err.Error(), "private") {
		t.Fatal("failed response became trusted state")
	}
	signed := token(t, claims(time.Now()))
	if _, err := v.Verify(signed, "caller-service", "target-service", time.Now()); err != nil {
		t.Fatal("still-valid cache was discarded")
	}
	v.mu.RLock()
	until := v.keys.ValidUntil
	v.mu.RUnlock()
	if !until.Equal(snapshot.ValidUntil) {
		t.Fatal("failed refresh renewed cache")
	}
	if _, err := v.Verify(signed, "caller-service", "target-service", until); err == nil {
		t.Fatal("expired snapshot allowed")
	}
	fail.Store(false)
	retired.Store(true)
	rearmJWKS(l)
	rotated, err := l.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := v.ReplaceKeys(rotated); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(signed, "caller-service", "target-service", time.Now()); err == nil {
		t.Fatal("removed key still accepted after explicit replacement")
	}
}

func TestJWKSNativeTLSAndResponseFailuresAreClosed(t *testing.T) {
	for _, fault := range []string{"redirect", "status", "media", "params", "encoding", "trailer", "oversize", "chunked_oversize", "header", "unknown_root", "hostname", "timeout"} {
		t.Run(fault, func(t *testing.T) {
			var redirected atomic.Int32
			destination := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Add(1) }))
			defer destination.Close()
			server, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch fault {
				case "redirect":
					http.Redirect(w, r, destination.URL, 302)
					return
				case "status":
					http.Error(w, "private-detail", 503)
					return
				case "media":
					w.Header().Set("Content-Type", "text/plain")
				case "params":
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
				case "encoding":
					w.Header().Set("Content-Encoding", "gzip")
				case "trailer":
					w.Header().Set("Trailer", "X-Extra")
				case "header":
					w.Header().Set("X-Large", strings.Repeat("a", 20*1024))
				case "oversize":
					_, _ = w.Write([]byte(strings.Repeat(" ", v1.MaxControlBytes+1)))
					return
				case "chunked_oversize":
					w.(http.Flusher).Flush()
					_, _ = w.Write([]byte(strings.Repeat(" ", v1.MaxControlBytes+1)))
					return
				case "timeout":
					<-r.Context().Done()
					return
				}
				_, _ = w.Write(jwksBytes(t, jwk(t)))
				if fault == "trailer" {
					w.Header().Set("X-Extra", "trailing")
				}
			})
			switch fault {
			case "unknown_root":
				other := &x509.Certificate{Raw: []byte("untrusted"), RawSubject: []byte("untrusted")}
				c.Roots = x509.NewCertPool()
				c.Roots.AddCert(other)
			case "hostname":
				c.URL = strings.Replace(c.URL, "127.0.0.1", "localhost", 1)
			case "timeout":
				c.Timeout = 30 * time.Millisecond
			}
			l := loader(t, c)
			got, err := l.Load(t.Context())
			if !errors.Is(err, ErrJWKSUnavailable) || len(got.Keys) != 0 || strings.Contains(err.Error(), server.URL) || strings.Contains(err.Error(), "private-detail") || redirected.Load() != 0 {
				t.Fatal("unsafe native failure", err)
			}
			if _, err := l.Load(t.Context()); !errors.Is(err, ErrJWKSRateLimited) {
				t.Fatal("failure did not consume refresh budget")
			}
		})
	}
}

func TestJWKSBodyExactBoundAndNoCacheHeaderExtension(t *testing.T) {
	for _, size := range []int{v1.MaxControlBytes, v1.MaxControlBytes + 1} {
		t.Run("body", func(t *testing.T) {
			data := jwksBytes(t, jwk(t))
			data = append(data, []byte(strings.Repeat(" ", size-len(data)))...)
			_, c := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "max-age=31536000")
				_, _ = w.Write(data)
			})
			l := loader(t, c)
			snapshot, err := l.Load(t.Context())
			if size == v1.MaxControlBytes {
				if err != nil || snapshot.ValidUntil.Sub(snapshot.LoadedAt) > 5*time.Minute {
					t.Fatal("exact bound or cache TTL", err)
				}
			} else if !errors.Is(err, ErrJWKSUnavailable) {
				t.Fatal("oversized body accepted")
			}
		})
	}
}

type jwksRoundTrip func(*http.Request) (*http.Response, error)

func (f jwksRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type jwksBlockedClose struct {
	io.Reader
	entered, release chan struct{}
}

func (b *jwksBlockedClose) Close() error { close(b.entered); <-b.release; return nil }

func TestJWKSShutdownRetainsBodyCloseOwnerAndRejectsLateSuccess(t *testing.T) {
	server, c := jwksServer(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected native request") })
	l := loader(t, c)
	entered, release := make(chan struct{}), make(chan struct{})
	l.client.Transport = jwksRoundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, TLS: &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{server.Certificate()}}}, Body: &jwksBlockedClose{Reader: strings.NewReader(string(jwksBytes(t, jwk(t)))), entered: entered, release: release}}, nil
	})
	result := make(chan error, 1)
	go func() { _, err := l.Load(t.Context()); result <- err }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("Close did not start")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := l.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("Shutdown released actual body owner", err)
	}
	l.mu.Lock()
	active := l.active
	l.mu.Unlock()
	if !active {
		t.Fatal("active capacity released before Close returned")
	}
	if _, err := l.Load(t.Context()); !errors.Is(err, ErrJWKSClosed) {
		t.Fatal("replacement request after shutdown")
	}
	close(release)
	select {
	case err := <-result:
		if !errors.Is(err, ErrJWKSUnavailable) {
			t.Fatal("late success escaped", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Load did not join")
	}
	if err := l.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestJWKSConfigurationAndConcurrentAdmission(t *testing.T) {
	_, base := jwksServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes(t, jwk(t)))
	})
	for _, address := range []string{"http://issuer.test/keys", "https://user:secret@issuer.test/keys", "https://issuer.test/keys?", "https://issuer.test/keys#", "https://issuer.test:", "https://issuer.test:0", "https://issuer.test:65536", "https://::1/keys", "https://[::1]:/keys", "https://bad_host/keys", "https://issuer.test/%2fkeys"} {
		c := base
		c.URL = address
		if _, err := NewJWKSLoader(c); !errors.Is(err, ErrConfig) {
			t.Fatal("bad URL accepted")
		}
	}
	for _, change := range []func(*JWKSConfig){func(c *JWKSConfig) { c.TTL = 6 * time.Minute }, func(c *JWKSConfig) { c.Timeout = 3 * time.Second }, func(c *JWKSConfig) { c.Roots = nil }} {
		c := base
		change(&c)
		if _, err := NewJWKSLoader(c); !errors.Is(err, ErrConfig) {
			t.Fatal("bad config accepted")
		}
	}
	l := loader(t, base)
	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := l.Load(t.Context())
			if err == nil {
				successes.Add(1)
			} else if !errors.Is(err, ErrJWKSRateLimited) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal("concurrent requests were queued or retried")
	}
}

func TestDecodeJWKSRejectsUnsafeKeysAndAmbiguousJSON(t *testing.T) {
	now := time.Now()
	for _, fault := range []string{"alg", "kty", "use", "key_ops", "private", "missing", "null", "short", "even_n", "leading_zero", "padding", "exponent", "duplicate_kid"} {
		t.Run(fault, func(t *testing.T) {
			entry := jwk(t)
			switch fault {
			case "alg":
				entry["alg"] = "HS256"
			case "kty":
				entry["kty"] = "oct"
			case "use":
				entry["use"] = "enc"
			case "key_ops":
				entry["key_ops"] = []string{"sign", "verify"}
			case "private":
				entry["d"] = "private-test-data"
			case "missing":
				delete(entry, "kid")
			case "null":
				entry["kid"] = nil
			case "short":
				entry["n"] = "AQ"
			case "even_n":
				entry["n"] = base64.RawURLEncoding.EncodeToString(new(big.Int).Sub(key(t).N, big.NewInt(1)).Bytes())
			case "leading_zero":
				entry["n"] = base64.RawURLEncoding.EncodeToString(append([]byte{0}, key(t).N.Bytes()...))
			case "padding":
				entry["n"] = entry["n"].(string) + "="
			case "exponent":
				entry["e"] = "Ag"
			}
			data := jwksBytes(t, entry)
			if fault == "duplicate_kid" {
				data = jwksBytes(t, entry, entry)
			}
			if got, err := decodeJWKS(data, now, now.Add(time.Minute)); !errors.Is(err, ErrJWKSUnavailable) || len(got.Keys) != 0 {
				t.Fatal("unsafe keys accepted")
			}
		})
	}
	for _, raw := range []string{`{"keys":null}`, `{"keys":[]}`, `{"keys":[null]}`, `{"keys":[],"keys":[]}`, `{"keys":[],"k\u0065ys":[]}`, `{"keys":[]} {}`, "{\"x\":\"\xff\"}"} {
		if _, err := decodeJWKS([]byte(raw), now, now.Add(time.Minute)); !errors.Is(err, ErrJWKSUnavailable) {
			t.Fatal("ambiguous JWKS accepted")
		}
	}
	entries := make([]map[string]any, 33)
	for i := range entries {
		entries[i] = jwk(t)
	}
	if _, err := decodeJWKS(jwksBytes(t, entries...), now, now.Add(time.Minute)); err == nil {
		t.Fatal("key count bound missing")
	}
	entry := jwk(t)
	delete(entry, "alg")
	delete(entry, "use")
	delete(entry, "key_ops")
	entry["x5u"] = "https://untrusted.invalid/ignored"
	entry["metadata"] = "ignored"
	if _, err := decodeJWKS(jwksBytes(t, entry), now, now.Add(time.Minute)); err != nil {
		t.Fatal("optional metadata changed fixed RSA policy", err)
	}
}

func FuzzJWKS(f *testing.F) {
	f.Add(jwksBytes(f, jwk(f)))
	f.Add([]byte(`{"keys":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		now := time.Unix(1800000000, 0)
		got, err := decodeJWKS(data, now, now.Add(time.Minute))
		if err != nil {
			if len(got.Keys) != 0 {
				t.Fatal("partial keys")
			}
			return
		}
		if _, err := copyKeys(got); err != nil {
			t.Fatal("invalid keys accepted")
		}
		for _, k := range got.Keys {
			if k.N.BitLen() < 2048 || k.N.BitLen() > 8192 {
				t.Fatal("unbounded RSA")
			}
		}
	})
}

type jwksLateTimerContext struct {
	context.Context
	deadline time.Time
}

func (c jwksLateTimerContext) Deadline() (time.Time, bool) { return c.deadline, true }

func TestJWKSAbsoluteDeadlineDoesNotDependOnContextTimerDelivery(t *testing.T) {
	server, c := jwksServer(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected native request") })
	l := loader(t, c)
	l.client.Transport = jwksRoundTrip(func(r *http.Request) (*http.Response, error) {
		// Parent advertises an earlier deadline but deliberately has no timer/Done.
		// context.WithTimeout therefore inherits it without installing a later timer.
		time.Sleep(30 * time.Millisecond)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, TLS: &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{server.Certificate()}}}, Body: io.NopCloser(strings.NewReader(string(jwksBytes(t, jwk(t)))))}, nil
	})
	parent := jwksLateTimerContext{Context: context.Background(), deadline: time.Now().Add(10 * time.Millisecond)}
	snapshot, err := l.Load(parent)
	if !errors.Is(err, ErrJWKSUnavailable) || len(snapshot.Keys) != 0 {
		t.Fatal("absolute deadline fence missing")
	}
}
