package delivery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/httpsig"
)

func renewalHandlerConfig(t *testing.T, f fixture) HandlerConfig {
	t.Helper()
	pool, err := NewSecurityRenewal(RenewalOptions{MaxActive: 1, Interval: 10 * time.Millisecond, Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return HandlerConfig{Verifier: f.verifier, ReplayNamespace: "instance-1", NativeExpiry: true, Renewal: pool,
		Prepare: func(context.Context, *tls.ConnectionState, httpsig.Request) (Key, Binding, error) {
			return f.key, f.binding, nil
		},
		Authorize: func(context.Context, httpsig.Request, Verified) (time.Time, error) {
			return time.Now().Add(time.Second), nil
		},
		BindRenewal: func(context.Context, *tls.ConnectionState, httpsig.Request, Verified, Key) (RenewalAuthority, error) {
			return RenewalAuthority{ExpiresAt: time.Now().Add(time.Minute), Check: func(context.Context) (time.Time, error) { return time.Now().Add(time.Second), nil }}, nil
		}, ReplayStore: replayFunc(func(context.Context, httpsig.Reservation) error { return nil }),
	}
}

func TestHandlerRenewalRequiresCompleteConfig(t *testing.T) {
	f := setupAt(t, httpsig.Gateway, false, time.Now())
	for _, mode := range []string{"native", "bind", "pool", "zero"} {
		cfg := renewalHandlerConfig(t, f)
		switch mode {
		case "native":
			cfg.NativeExpiry = false
		case "bind":
			cfg.BindRenewal = nil
		case "pool":
			cfg.Renewal = nil
		case "zero":
			cfg.Renewal = &SecurityRenewal{}
		}
		if _, err := NewHandler(cfg, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); err == nil {
			t.Fatal("accepted incomplete renewal", mode)
		}
	}
}

type renewalWriter struct {
	*httptest.ResponseRecorder
	once    sync.Once
	aborted chan struct{}
}

func (w *renewalWriter) SetReadDeadline(time.Time) error {
	w.once.Do(func() { close(w.aborted) })
	return nil
}
func (w *renewalWriter) SetWriteDeadline(time.Time) error { return nil }

func TestHandlerRenewalBlockedCheckerOwnsPoolAndShutdown(t *testing.T) {
	f := setupAt(t, httpsig.Gateway, false, time.Now())
	cfg := renewalHandlerConfig(t, f)
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	cfg.BindRenewal = func(context.Context, *tls.ConnectionState, httpsig.Request, Verified, Key) (RenewalAuthority, error) {
		return RenewalAuthority{ExpiresAt: time.Now().Add(time.Minute), Check: func(context.Context) (time.Time, error) {
			close(entered)
			<-release
			return time.Now().Add(time.Second), nil
		}}, nil
	}
	var commits atomic.Int32
	cfg.ReplayStore = replayFunc(func(context.Context, httpsig.Reservation) error { commits.Add(1); return nil })
	h, err := NewManagedHandler(cfg, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	if err != nil {
		t.Fatal(err)
	}
	w := &renewalWriter{ResponseRecorder: httptest.NewRecorder(), aborted: make(chan struct{})}
	done := make(chan struct{})
	go func() { h.ServeHTTP(w, inboundHTTP(t, f)); close(done) }()
	waitRenewal(t, entered)
	waitRenewal(t, w.aborted)
	rejected := httptest.NewRecorder()
	h.ServeHTTP(rejected, inboundHTTP(t, f))
	if rejected.Code != 429 || rejected.Header().Get("Retry-After") != "1" || commits.Load() != 1 || cfg.Renewal.Active() != 1 {
		t.Fatal("blocked owner released or repeated admission", rejected.Code, commits.Load())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if h.Shutdown(ctx) == nil {
		t.Fatal("shutdown released blocked checker")
	}
	close(release)
	waitRenewal(t, done)
	if err := h.Shutdown(t.Context()); err != nil || cfg.Renewal.Active() != 0 {
		t.Fatal("cleanup failed", err)
	}
}

func TestHandlerRenewalSignedNativeSSE(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "http1", true: "http2"}[h2], func(t *testing.T) {
			f := setupAt(t, httpsig.Gateway, false, time.Now())
			cfg := renewalHandlerConfig(t, f)
			var prepares, commits, dispatches, checks atomic.Int32
			cfg.Prepare = func(context.Context, *tls.ConnectionState, httpsig.Request) (Key, Binding, error) {
				prepares.Add(1)
				return f.key, f.binding, nil
			}
			cfg.ReplayStore = replayFunc(func(context.Context, httpsig.Reservation) error { commits.Add(1); return nil })
			cfg.BindRenewal = func(context.Context, *tls.ConnectionState, httpsig.Request, Verified, Key) (RenewalAuthority, error) {
				return RenewalAuthority{ExpiresAt: time.Now().Add(time.Minute), Check: func(context.Context) (time.Time, error) { checks.Add(1); return time.Now().Add(time.Second), nil }}, nil
			}
			h, err := NewManagedHandler(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dispatches.Add(1)
				w.Header().Set("Content-Type", "text/event-stream")
				ticker := time.NewTicker(100 * time.Millisecond)
				defer ticker.Stop()
				end := time.NewTimer(6 * time.Second)
				defer end.Stop()
				for {
					select {
					case <-r.Context().Done():
						t.Error("renewed stream canceled", context.Cause(r.Context()))
						return
					case <-end.C:
						return
					case <-ticker.C:
						if _, err := io.WriteString(w, "data: alive\n\n"); err != nil {
							return
						}
						w.(http.Flusher).Flush()
					}
				}
			}))
			if err != nil {
				t.Fatal(err)
			}
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
			der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(leaf)
			server := httptest.NewUnstartedServer(h)
			server.EnableHTTP2 = h2
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
			server.StartTLS()
			defer server.Close()
			client := server.Client()
			client.Timeout = 10 * time.Second
			client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
			signed := inboundHTTP(t, f)
			req, err := http.NewRequestWithContext(t.Context(), signed.Method, server.URL+signed.RequestURI, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = signed.Host
			req.Header = signed.Header
			response, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || response.StatusCode != 200 || len(data) == 0 || (response.ProtoMajor == 2) != h2 {
				t.Fatal("stream failed", response.Status, err, response.Proto)
			}
			if err := h.Shutdown(t.Context()); err != nil {
				t.Fatal(err)
			}
			if prepares.Load() != 1 || commits.Load() != 1 || dispatches.Load() != 1 || checks.Load() < 5 || cfg.Renewal.Active() != 0 {
				t.Fatal("repeated admission or leaked owner", prepares.Load(), commits.Load(), dispatches.Load(), checks.Load())
			}
		})
	}
}

func TestHandlerRenewalAuthorityHardBounds(t *testing.T) {
	for _, mode := range []string{"zero", "missing", "expired", "bind error", "session", "certificate", "jwt", "parent", "invalid renewal"} {
		t.Run(mode, func(t *testing.T) {
			f := setupAt(t, httpsig.Gateway, mode == "jwt", time.Now())
			cfg := renewalHandlerConfig(t, f)
			r := inboundHTTP(t, f)
			hard := time.Now().Add(150 * time.Millisecond)
			if mode == "certificate" {
				r.TLS.VerifiedChains[0][0].NotAfter = hard
			}
			if mode == "parent" {
				ctx, cancel := context.WithDeadline(r.Context(), hard)
				defer cancel()
				r = r.WithContext(ctx)
			}
			var commits atomic.Int32
			cfg.ReplayStore = replayFunc(func(context.Context, httpsig.Reservation) error { commits.Add(1); return nil })
			cfg.BindRenewal = func(_ context.Context, _ *tls.ConnectionState, _ httpsig.Request, v Verified, _ Key) (RenewalAuthority, error) {
				a := RenewalAuthority{ExpiresAt: time.Now().Add(time.Minute)}
				a.Check = func(context.Context) (time.Time, error) { return minTime(time.Now().Add(time.Second), hard), nil }
				switch mode {
				case "zero":
					a.ExpiresAt = time.Time{}
				case "expired":
					a.ExpiresAt = time.Now().Add(-time.Second)
				case "missing":
					a.Check = nil
				case "bind error":
					return a, ErrForbidden
				case "session":
					a.ExpiresAt = hard
				case "jwt":
					identity, _ := v.Identity()
					hard = identity.ExpiresAt
					a.ExpiresAt = hard.Add(time.Minute)
					a.Check = func(context.Context) (time.Time, error) { return hard.Add(time.Second), nil }
				case "invalid renewal":
					a.Check = func(context.Context) (time.Time, error) { return time.Now().Add(6 * time.Second), nil }
				}
				return a, nil
			}
			h, err := NewManagedHandler(cfg, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				if mode == "zero" || mode == "missing" || mode == "expired" || mode == "bind error" {
					t.Error("invalid authority dispatched")
					return
				}
				deadline, ok := r.Context().Deadline()
				if !ok {
					t.Error("missing hard context deadline")
				}
				if mode == "session" || mode == "certificate" || mode == "parent" || mode == "jwt" {
					if !deadline.Equal(hard) {
						t.Error("hard deadline replaced", deadline, hard)
					}
				}
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
					t.Error("hard/invalid lease did not cancel")
				}
			}))
			if err != nil {
				t.Fatal(err)
			}
			w := &renewalWriter{ResponseRecorder: httptest.NewRecorder(), aborted: make(chan struct{})}
			h.ServeHTTP(w, r)
			if mode == "zero" || mode == "missing" || mode == "expired" || mode == "bind error" {
				want := 503
				if mode == "bind error" {
					want = 403
				}
				if w.Code != want || commits.Load() != 0 {
					t.Fatal("invalid authority consumed replay", w.Code)
				}
			}
			if cfg.Renewal.Active() != 0 {
				t.Fatal("owner leaked")
			}
		})
	}
}
