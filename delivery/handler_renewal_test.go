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
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-sdk/internal/quictest"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/transport/quiccontrol"
	"github.com/solodyagin/outgate-sdk/transport/quichttp"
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
	for _, protocol := range []string{"http1", "http2", "http3", "reverse-http3"} {
		t.Run(protocol, func(t *testing.T) {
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
			client, origin := renewalNativeClient(t, h, protocol)
			signed := inboundHTTP(t, f)
			req, err := http.NewRequestWithContext(t.Context(), signed.Method, origin+signed.RequestURI, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = signed.Host
			req.Header = signed.Header
			response, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if protocol == "http3" {
				response.Body.Close()
				if response.StatusCode != 503 || commits.Load() != 0 || dispatches.Load() != 0 {
					t.Fatal("unsupported expiry reached replay/dispatch", response.Status)
				}
				if err := h.Shutdown(t.Context()); err != nil {
					t.Fatal(err)
				}
				if cfg.Renewal.Active() != 0 {
					t.Fatal("unsupported transport leaked owner")
				}
				return
			}
			data, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || response.StatusCode != 200 || len(data) == 0 || response.ProtoMajor != map[string]int{"http1": 1, "http2": 2, "http3": 3, "reverse-http3": 3}[protocol] {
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

func renewalNativeClient(t *testing.T, h http.Handler, protocol string) (*http.Client, string) {
	t.Helper()
	if protocol == "reverse-http3" {
		return renewalReverseClient(t, h)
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
	server.EnableHTTP2 = protocol == "http2"
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 10 * time.Second
	client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	if protocol == "http3" {
		packet, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		h3 := &http3.Server{Handler: h, TLSConfig: server.TLS.Clone()}
		done := make(chan error, 1)
		go func() { done <- h3.Serve(packet) }()
		t.Cleanup(func() { _ = h3.Close(); _ = packet.Close(); <-done })
		transport := &http3.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
		t.Cleanup(func() { _ = transport.Close() })
		client = &http.Client{Transport: transport, Timeout: 10 * time.Second}
		return client, "https://" + packet.LocalAddr().String()
	}
	return client, server.URL
}

// Exercise the recipient boundary on multiplexed native transports. A failed
// authority must abort its stream while retaining ownership of unfinished work.
func TestHandlerRenewalNativeSiblingIsolation(t *testing.T) {
	for _, protocol := range []string{"http2", "reverse-http3"} {
		for _, mode := range []string{"revoked", "blocked checker", "blocked cleanup"} {
			t.Run(protocol+"/"+mode, func(t *testing.T) {
				f := setupAt(t, httpsig.Gateway, false, time.Now())
				cfg := renewalHandlerConfig(t, f)
				cfg.Renewal, _ = NewSecurityRenewal(RenewalOptions{MaxActive: 2, Interval: 10 * time.Millisecond, Timeout: 100 * time.Millisecond})
				var failed atomic.Bool
				var prepares, commits, dispatches atomic.Int32
				cfg.Prepare = func(context.Context, *tls.ConnectionState, httpsig.Request) (Key, Binding, error) {
					prepares.Add(1)
					return f.key, f.binding, nil
				}
				cfg.ReplayStore = replayFunc(func(context.Context, httpsig.Reservation) error { commits.Add(1); return nil })
				checkerEntered, checkerRelease := make(chan struct{}), make(chan struct{})
				cleanupEntered, cleanupRelease := make(chan struct{}), make(chan struct{})
				var checkerOnce, cleanupOnce sync.Once
				defer checkerOnce.Do(func() { close(checkerRelease) })
				defer cleanupOnce.Do(func() { close(cleanupRelease) })
				cfg.BindRenewal = func(_ context.Context, _ *tls.ConnectionState, meta httpsig.Request, _ Verified, _ Key) (RenewalAuthority, error) {
					target := meta.RawURI == f.request.RawURI
					return RenewalAuthority{ExpiresAt: time.Now().Add(time.Minute), Check: func(context.Context) (time.Time, error) {
						if target && failed.Load() {
							if mode == "blocked checker" {
								close(checkerEntered)
								<-checkerRelease
							}
							return time.Time{}, ErrForbidden
						}
						return time.Now().Add(time.Second), nil
					}}, nil
				}
				siblingsDone := make(chan struct{})
				var siblingOnce sync.Once
				defer siblingOnce.Do(func() { close(siblingsDone) })
				addresses := make(chan string, 2)
				h, err := NewManagedHandler(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					dispatches.Add(1)
					addresses <- r.RemoteAddr
					_, _ = io.WriteString(w, "data: start\n\n")
					w.(http.Flusher).Flush()
					if r.RequestURI == f.request.RawURI {
						<-r.Context().Done()
						return
					}
					select {
					case <-siblingsDone:
					case <-r.Context().Done():
						t.Error("sibling canceled", context.Cause(r.Context()))
						return
					}
					_, _ = io.WriteString(w, "data: end\n\n")
				}))
				if err != nil {
					t.Fatal(err)
				}
				wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if mode == "blocked cleanup" && r.RequestURI == f.request.RawURI {
						r.Body = &renewalCleanupBody{ReadCloser: r.Body, entered: cleanupEntered, release: cleanupRelease}
					}
					h.ServeHTTP(w, r)
				})
				client, origin := renewalNativeClient(t, wrapped, protocol)
				send := func(sibling bool) *http.Response {
					requestFixture := f
					if sibling {
						requestFixture.request.RawURI += "&sibling=1"
					}
					signed := inboundHTTP(t, requestFixture)
					req, err := http.NewRequestWithContext(t.Context(), signed.Method, origin+signed.RequestURI, nil)
					if err != nil {
						t.Fatal(err)
					}
					req.Host, req.Header = signed.Host, signed.Header
					response, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					if response.StatusCode != 200 {
						response.Body.Close()
						t.Fatal(response.Status)
					}
					return response
				}
				target := send(false)
				defer target.Body.Close()
				sibling := send(true)
				defer sibling.Body.Close()
				if a, b := <-addresses, <-addresses; a != b {
					t.Fatal("streams used different connections")
				}
				failed.Store(true)
				_, readErr := io.ReadAll(target.Body)
				if readErr == nil {
					t.Fatal("failed authority completed normally")
				}
				if mode == "blocked checker" {
					waitRenewal(t, checkerEntered)
				}
				if mode == "blocked cleanup" {
					waitRenewal(t, cleanupEntered)
				}
				if mode != "revoked" {
					if cfg.Renewal.Active() != 2 {
						t.Fatal("unfinished owner released")
					}
					rejected := sendRenewalRequest(t, client, origin, inboundHTTP(t, f))
					if rejected.StatusCode != 429 || rejected.Header.Get("Retry-After") != "1" {
						t.Fatal("missing saturation", rejected.Status)
					}
					rejected.Body.Close()
					ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
					if h.Shutdown(ctx) == nil {
						t.Error("shutdown lost active owners")
					}
					cancel()
				}
				checkerOnce.Do(func() { close(checkerRelease) })
				cleanupOnce.Do(func() { close(cleanupRelease) })
				siblingOnce.Do(func() { close(siblingsDone) })
				data, err := io.ReadAll(sibling.Body)
				if err != nil || string(data) != "data: start\n\ndata: end\n\n" {
					t.Fatal("sibling failed", string(data), err)
				}
				if err := h.Shutdown(t.Context()); err != nil {
					t.Fatal(err)
				}
				if cfg.Renewal.Active() != 0 || prepares.Load() != 2 || commits.Load() != 2 || dispatches.Load() != 2 {
					t.Fatal("leaked owner or repeated admission")
				}
			})
		}
	}
}

type renewalCleanupBody struct {
	io.ReadCloser
	entered chan struct{}
	release chan struct{}
}

func (b *renewalCleanupBody) Close() error {
	close(b.entered)
	<-b.release
	return b.ReadCloser.Close()
}

func sendRenewalRequest(t *testing.T, client *http.Client, origin string, signed *http.Request) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), signed.Method, origin+signed.RequestURI, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host, req.Header = signed.Host, signed.Header
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func renewalReverseClient(t *testing.T, h http.Handler) (*http.Client, string) {
	t.Helper()
	sc, gc := quictest.Pair(t, true, v1.QUICALPN)
	reg, ack := quictest.Fixtures(t, true)
	type accepted struct {
		carrier *quiccontrol.Carrier
		err     error
	}
	result := make(chan accepted, 1)
	go func() {
		carrier, err := quiccontrol.Accept(t.Context(), gc, quiccontrol.Options{}, func(context.Context, tls.ConnectionState, []byte, v1.Register) (v1.RegisterAck, error) {
			return ack, nil
		})
		result <- accepted{carrier, err}
	}()
	carrier, _, err := quiccontrol.Open(t.Context(), sc, quiccontrol.Options{}, []byte("test-only-grant"), reg)
	if err != nil {
		t.Fatal(err)
	}
	peer := <-result
	if peer.err != nil {
		t.Fatal(peer.err)
	}
	service, err := quichttp.NewService(carrier, h)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- service.Serve() }()
	gateway, err := quichttp.NewGateway(peer.carrier)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gateway.Close(); _ = service.Close(); <-done })
	return &http.Client{Transport: gateway, Timeout: 10 * time.Second}, "https://gateway.example:9443"
}
