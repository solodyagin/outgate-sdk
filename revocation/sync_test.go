package revocation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

func syncTLS(t *testing.T) (tls.Certificate, tls.Certificate, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test authority"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	must(t, err)
	ca, err = x509.ParseCertificate(raw)
	must(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	makeCert := func(serial int64, client bool) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, err)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		if client {
			uri, err := url.Parse("spiffe://outgate.test/service/target/instance/one")
			must(t, err)
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			leaf.URIs = []*url.URL{uri}
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		must(t, err)
		return tls.Certificate{Certificate: [][]byte{der, raw}, PrivateKey: key}
	}
	return makeCert(2, false), makeCert(3, true), roots
}

func syncFixture(t *testing.T, handler http.HandlerFunc) (*SQLite, SyncConfig, *httptest.Server) {
	t.Helper()
	serverCert, clientCert, roots := syncTLS(t)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	t.Cleanup(server.Close)
	config := SQLiteConfig{Path: filepath.Join(t.TempDir(), "recipient.db"), ServiceID: "target", Epoch: [32]byte{1}, Capacity: 32, MaxBatch: 32}
	must(t, InitializeSQLite(t.Context(), config))
	store, err := OpenSQLite(t.Context(), config)
	must(t, err)
	t.Cleanup(func() { must(t, store.Close()) })
	return store, SyncConfig{Store: store, Endpoint: server.URL + "/outgate/revocations", TrustDomain: "outgate.test", ServerRoots: roots, Certificate: clientCert, GrantID: base64.RawURLEncoding.EncodeToString(make([]byte, 16)), CredentialExpiresAt: time.Now().Add(30 * time.Minute)}, server
}
func syncer(t *testing.T, c SyncConfig) *Synchronizer {
	t.Helper()
	s, err := NewSynchronizer(t.Context(), c)
	must(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		must(t, s.Shutdown(ctx))
	})
	return s
}
func syncResponse(r *http.Request, cursor uint64) v1.UserRevocationsResponse {
	observed := time.Now().Unix()
	result := v1.UserRevocationsResponse{ServiceID: "target", Scope: "user", Epoch: hex.EncodeToString(append([]byte{1}, make([]byte, 31)...)), Full: r.URL.Query().Get("cursor") == "", Cursor: v1.U64(cursor), ObservedAt: v1.U64(observed), ValidUntil: v1.U64(observed + 30), Entries: []v1.UserRevocationEntry{}}
	base, _ := strconv.ParseUint(r.URL.Query().Get("cursor"), 10, 64)
	result.BaseCursor = v1.U64(base)
	return result
}
func sendSync(w http.ResponseWriter, r v1.UserRevocationsResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(r)
}

func TestSynchronizerMTLSFullDeltaRetentionAndReopen(t *testing.T) {
	var calls atomic.Int32
	var requestsMu sync.Mutex
	var fulls []bool
	store, c, server := syncFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("X-Outgate-Deployment-Grant-ID") != base64.RawURLEncoding.EncodeToString(make([]byte, 16)) || r.Header.Get("Cookie") != "" || r.URL.Path != "/outgate/revocations" || r.URL.Query().Get("scope") != "user" {
			t.Error("request not authenticated/bound")
			w.WriteHeader(403)
			return
		}
		n := calls.Add(1)
		response := syncResponse(r, 1)
		if n >= 2 {
			response.Cursor = 2
		}
		if n == 2 {
			response.Entries = []v1.UserRevocationEntry{{Kind: "sid", Issuer: "https://issuer.example", Value: "session-1", ExpiresAt: v1.U64(time.Now().Add(time.Hour).Unix())}}
		}
		requestsMu.Lock()
		fulls = append(fulls, response.Full)
		requestsMu.Unlock()
		sendSync(w, response)
	})
	_ = server
	s := syncer(t, c)
	if _, err := store.CheckUser(t.Context(), identity(time.Now())); !errors.Is(err, ErrUnavailable) {
		t.Fatal("ready before first Full", err)
	}
	must(t, s.Sync(t.Context()))
	_, err := store.CheckUser(t.Context(), identity(time.Now()))
	must(t, err)
	must(t, s.Sync(t.Context()))
	if _, err := store.CheckUser(t.Context(), identity(time.Now())); !errors.Is(err, ErrRevoked) {
		t.Fatal("fetched revocation not applied", err)
	}
	must(t, s.Sync(t.Context())) // empty same-cursor heartbeat
	if err := store.Apply(t.Context(), update(store.config, time.Now(), 3)); !errors.Is(err, ErrInUse) {
		t.Fatal("mixed authority accepted", err)
	}
	if err := store.Close(); !errors.Is(err, ErrInUse) {
		t.Fatal("store closed under synchronizer", err)
	}
	must(t, s.Shutdown(t.Context()))
	must(t, store.Close())
	reopened, err := OpenSQLite(t.Context(), store.config)
	must(t, err)
	t.Cleanup(func() { must(t, reopened.Close()) })
	c.Store = reopened
	second := syncer(t, c)
	must(t, second.Sync(t.Context())) // Full omission must retain live revoke
	if _, err := reopened.CheckUser(t.Context(), identity(time.Now())); !errors.Is(err, ErrRevoked) {
		t.Fatal("reopen/Full omission lost revoke", err)
	}
	must(t, second.Shutdown(t.Context()))
	must(t, s.Shutdown(t.Context())) // stale handle is harmless
	requestsMu.Lock()
	defer requestsMu.Unlock()
	if len(fulls) != 4 || !fulls[0] || fulls[1] || fulls[2] || !fulls[3] {
		t.Fatal("wrong Full/Delta request sequence")
	}
}

func TestSynchronizerFailuresRequireFullRecovery(t *testing.T) {
	for _, fault := range []string{"status", "redirect", "partial", "wrong-service", "wrong-epoch", "gap", "wrong-full", "wrong-base", "rollback-cursor", "future", "stale", "malformed", "oversize", "chunked-oversize", "compressed", "missing-no-store", "duplicate-type", "wrong-type"} {
		t.Run(fault, func(t *testing.T) {
			var mode atomic.Bool
			var expectedFull atomic.Bool
			store, c, _ := syncFixture(t, func(w http.ResponseWriter, r *http.Request) {
				response := syncResponse(r, 1)
				if !mode.Load() {
					expectedFull.Store(response.Full)
					sendSync(w, response)
					return
				}
				switch fault {
				case "status":
					w.WriteHeader(503)
					return
				case "redirect":
					w.Header().Set("Location", "https://must-not-follow.invalid/outgate/revocations")
					w.WriteHeader(302)
					return
				case "partial":
					w.WriteHeader(206)
					return
				case "wrong-service":
					response.ServiceID = "other"
				case "wrong-epoch":
					response.Epoch = strings.Repeat("02", 32)
				case "gap":
					response.Gap = true
					response.ValidUntil = response.ObservedAt
				case "wrong-full":
					response.Full = true
					response.BaseCursor = 0
				case "wrong-base":
					response.BaseCursor = 0
				case "rollback-cursor":
					response.Cursor = 0
				case "future":
					response.ObservedAt += 60
					response.ValidUntil += 60
				case "stale":
					response.ObservedAt -= 60
					response.ValidUntil -= 60
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				switch fault {
				case "malformed":
					_, _ = io.WriteString(w, `{"sid":"do-not-log-this"}`)
					return
				case "oversize":
					w.Header().Set("Content-Length", strconv.Itoa(v1.MaxRevocationBytes+1))
					_, _ = io.WriteString(w, strings.Repeat(" ", v1.MaxRevocationBytes+1))
					return
				case "chunked-oversize":
					w.(http.Flusher).Flush()
					_, _ = io.WriteString(w, strings.Repeat(" ", v1.MaxRevocationBytes+1))
					return
				case "compressed":
					w.Header().Set("Content-Encoding", "gzip")
				case "missing-no-store":
					w.Header().Del("Cache-Control")
				case "duplicate-type":
					w.Header().Add("Content-Type", "application/json")
				case "wrong-type":
					w.Header().Set("Content-Type", "text/html")
				}
				_ = json.NewEncoder(w).Encode(response)
			})
			s := syncer(t, c)
			must(t, s.Sync(t.Context()))
			mode.Store(true)
			if err := s.Sync(t.Context()); !errors.Is(err, ErrUnavailable) {
				t.Fatal("bad response admitted", err)
			}
			position, err := store.Position(t.Context())
			must(t, err)
			if !position.FullRequired || position.Cursor != 1 {
				t.Fatal("failure committed/retained freshness")
			}
			if _, err := store.CheckUser(t.Context(), identity(time.Now())); !errors.Is(err, ErrUnavailable) {
				t.Fatal("failure did not close user lease", err)
			}
			mode.Store(false)
			must(t, s.Sync(t.Context()))
			if !expectedFull.Load() {
				t.Fatal("recovery skipped Full")
			}
		})
	}
}

type syncRoundTripFunc func(*http.Request) (*http.Response, error)

func (f syncRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type syncBlockedClose struct {
	io.ReadCloser
	entered, release chan struct{}
}

func (b *syncBlockedClose) Close() error { close(b.entered); <-b.release; return b.ReadCloser.Close() }

func TestSynchronizerShutdownRetainsActualIOOwnership(t *testing.T) {
	store, c, _ := syncFixture(t, func(w http.ResponseWriter, r *http.Request) { sendSync(w, syncResponse(r, 1)) })
	s := syncer(t, c)
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	s.client.Transport = syncRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		response, err := s.transport.RoundTrip(r)
		if err == nil {
			response.Body = &syncBlockedClose{ReadCloser: response.Body, entered: entered, release: release}
		}
		return response, err
	})
	done := make(chan error, 1)
	go func() { done <- s.Sync(t.Context()) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("response never reached Close")
	}
	if _, err := NewSynchronizer(t.Context(), c); !errors.Is(err, ErrInUse) {
		t.Fatal("second source owner accepted", err)
	}
	if err := s.Sync(t.Context()); !errors.Is(err, ErrInUse) {
		t.Fatal("overlapping sync accepted", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("shutdown released blocked I/O", err)
	}
	if err := store.Close(); !errors.Is(err, ErrInUse) {
		t.Fatal("blocked callback lost store owner", err)
	}
	if _, err := store.CheckUser(t.Context(), identity(time.Now())); !errors.Is(err, ErrUnavailable) {
		t.Fatal("shutdown left freshness open", err)
	}
	close(release)
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal("late response revived sync", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("attempt did not finish")
	}
	must(t, s.Shutdown(t.Context()))
	position, err := store.Position(t.Context())
	must(t, err)
	if position.Cursor != 0 || !position.FullRequired {
		t.Fatal("late response committed")
	}
	next := syncer(t, c)
	must(t, next.Sync(t.Context()))
	must(t, s.Shutdown(t.Context()))
	if _, err := store.CheckUser(t.Context(), identity(time.Now())); err != nil {
		t.Fatal("old shutdown invalidated new owner", err)
	}
}

func TestSynchronizerRunTimeoutRecoveryAndSingleWorker(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	var active, maxActive, calls atomic.Int32
	_, c, _ := syncFixture(t, func(w http.ResponseWriter, r *http.Request) {
		count := active.Add(1)
		defer active.Add(-1)
		for old := maxActive.Load(); count > old && !maxActive.CompareAndSwap(old, count); old = maxActive.Load() {
		}
		calls.Add(1)
		if fail.Load() {
			<-r.Context().Done()
			return
		}
		sendSync(w, syncResponse(r, 1))
	})
	c.Interval = 100 * time.Millisecond
	c.Timeout = 50 * time.Millisecond
	s := syncer(t, c)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls.Load() < 2 {
		t.Fatal("Run failed to poll after timeout")
	}
	if err := s.Sync(t.Context()); !errors.Is(err, ErrInUse) {
		t.Fatal("Sync overlapped Run", err)
	}
	fail.Store(false)
	for time.Now().Before(deadline) {
		position, err := c.Store.Position(t.Context())
		must(t, err)
		if !position.FullRequired {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if position, err := c.Store.Position(t.Context()); err != nil || position.FullRequired {
		t.Fatal("Run never recovered Full", err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run ignored cancellation")
	}
	must(t, s.Shutdown(t.Context()))
	if maxActive.Load() > 1 {
		t.Fatal("overlapping HTTP poll workers")
	}
}

func TestSynchronizerTrustAndConfiguration(t *testing.T) {
	_, c, _ := syncFixture(t, func(w http.ResponseWriter, r *http.Request) { sendSync(w, syncResponse(r, 1)) })
	for _, modify := range []func(*SyncConfig){
		func(c *SyncConfig) { c.Endpoint = "http://gateway.test/outgate/revocations" },
		func(c *SyncConfig) { c.Endpoint += "?cursor=0" },
		func(c *SyncConfig) { c.Endpoint += "#fragment" },
		func(c *SyncConfig) { c.Endpoint = strings.Replace(c.Endpoint, "/outgate/revocations", "/other", 1) },
		func(c *SyncConfig) { c.ServerRoots = nil }, func(c *SyncConfig) { c.GrantID = "secret" },
		func(c *SyncConfig) { c.TrustDomain = "other.test" }, func(c *SyncConfig) { c.Interval = 16 * time.Second }, func(c *SyncConfig) { c.Timeout = 3 * time.Second }, func(c *SyncConfig) { c.CredentialExpiresAt = time.Now().Add(-time.Second) },
		func(c *SyncConfig) { c.Certificate.PrivateKey = nil },
	} {
		invalid := c
		modify(&invalid)
		if owner, err := NewSynchronizer(t.Context(), invalid); err == nil {
			owner.Shutdown(t.Context())
			t.Fatal("invalid sync configuration accepted")
		}
	}
	_, _, wrongRoots := syncTLS(t)
	c.ServerRoots = wrongRoots
	s := syncer(t, c)
	if err := s.Sync(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("unknown server CA accepted", err)
	}
}

func TestSQLiteInvalidationDuringFullCannotReviveFreshness(t *testing.T) {
	store, c, now := setup(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	store.clock = func() time.Time { once.Do(func() { close(entered); <-release }); return *now }
	done := make(chan error, 1)
	go func() { done <- store.Apply(t.Context(), update(c, *now, 1)) }()
	<-entered
	store.invalidate()
	close(release)
	must(t, <-done)
	if _, err := store.CheckUser(t.Context(), identity(*now)); !errors.Is(err, ErrUnavailable) {
		t.Fatal("in-flight Full cleared a later invalidation", err)
	}
	position, err := store.Position(t.Context())
	must(t, err)
	if !position.FullRequired {
		t.Fatal("invalidation did not require a newer Full")
	}
	must(t, store.Apply(t.Context(), update(c, *now, 1)))
	_, err = store.CheckUser(t.Context(), identity(*now))
	must(t, err)
}

type syncCloseError struct{ io.ReadCloser }

func (b syncCloseError) Close() error {
	_ = b.ReadCloser.Close()
	return errors.New("injected response close failure")
}

func TestSynchronizerCloseAndStoreWriteFailuresDoNotCommit(t *testing.T) {
	for _, fault := range []string{"close", "write"} {
		t.Run(fault, func(t *testing.T) {
			store, c, _ := syncFixture(t, func(w http.ResponseWriter, r *http.Request) {
				response := syncResponse(r, 1)
				response.Entries = []v1.UserRevocationEntry{{Kind: "sid", Issuer: "https://issuer.example", Value: "session-1", ExpiresAt: v1.U64(time.Now().Add(time.Hour).Unix())}}
				sendSync(w, response)
			})
			s := syncer(t, c)
			if fault == "write" {
				_, err := store.db.ExecContext(t.Context(), `CREATE TRIGGER fail_sync_metadata BEFORE UPDATE ON metadata BEGIN SELECT RAISE(FAIL,'injected'); END;`)
				must(t, err)
			} else {
				s.client.Transport = syncRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					response, err := s.transport.RoundTrip(r)
					if err == nil {
						response.Body = syncCloseError{response.Body}
					}
					return response, err
				})
			}
			if err := s.Sync(t.Context()); !errors.Is(err, ErrUnavailable) {
				t.Fatal("failed cleanup/write admitted snapshot", err)
			}
			position, err := store.Position(t.Context())
			must(t, err)
			if !position.FullRequired || position.Cursor != 0 {
				t.Fatal("failed attempt committed cursor")
			}
			var count int
			must(t, store.db.QueryRowContext(t.Context(), "SELECT count(*) FROM revoked").Scan(&count))
			if count != 0 {
				t.Fatal("failed attempt left partial revocations")
			}
		})
	}
}

func TestSynchronizerCredentialDeadlineCancelsHTTP(t *testing.T) {
	received := make(chan struct{}, 1)
	_, c, _ := syncFixture(t, func(w http.ResponseWriter, r *http.Request) { received <- struct{}{}; <-r.Context().Done() })
	c.CredentialExpiresAt = time.Now().Add(150 * time.Millisecond)
	s := syncer(t, c)
	start := time.Now()
	if err := s.Sync(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("expired credential accepted", err)
	}
	select {
	case <-received:
	default:
		t.Fatal("deadline test never reached HTTP")
	}
	if time.Since(start) > time.Second {
		t.Fatal("HTTP ignored credential hard deadline")
	}
}

func TestSynchronizerTimeoutInvalidatesWhileCloseIsBlocked(t *testing.T) {
	store, c, _ := syncFixture(t, func(w http.ResponseWriter, r *http.Request) { sendSync(w, syncResponse(r, 1)) })
	c.Timeout = 100 * time.Millisecond
	s := syncer(t, c)
	must(t, s.Sync(t.Context()))
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	s.client.Transport = syncRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		response, err := s.transport.RoundTrip(r)
		if err == nil {
			response.Body = &syncBlockedClose{ReadCloser: response.Body, entered: entered, release: release}
		}
		return response, err
	})
	done := make(chan error, 1)
	go func() { done <- s.Sync(t.Context()) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("Close did not start")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		position, err := store.Position(t.Context())
		must(t, err)
		if position.FullRequired {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := store.CheckUser(t.Context(), identity(time.Now())); !errors.Is(err, ErrUnavailable) {
		t.Fatal("timeout left prior freshness usable while Close blocked", err)
	}
	if err := store.Close(); !errors.Is(err, ErrInUse) {
		t.Fatal("timeout released actual owner", err)
	}
	close(release)
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal("late response renewed freshness", err)
		}
	case <-time.After(time.Second):
		t.Fatal("attempt failed to join")
	}
}

func TestSynchronizerRejectsServerHostnameMismatch(t *testing.T) {
	_, c, _ := syncFixture(t, func(w http.ResponseWriter, r *http.Request) { sendSync(w, syncResponse(r, 1)) })
	c.Endpoint = strings.Replace(c.Endpoint, "127.0.0.1", "localhost", 1)
	s := syncer(t, c)
	if err := s.Sync(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("wrong server hostname accepted", err)
	}
}

func TestSynchronizerInvalidationDuringFetchCannotRecoverFull(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	var once sync.Once
	store, c, _ := syncFixture(t, func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(entered); <-release })
		sendSync(w, syncResponse(r, 1))
	})
	s := syncer(t, c)
	done := make(chan error, 1)
	go func() { done <- s.Sync(t.Context()) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("fetch not entered")
	}
	store.invalidate()
	release <- struct{}{}
	if err := <-done; !errors.Is(err, ErrUnavailable) {
		t.Fatal("late Full removed later failure", err)
	}
	p, err := store.Position(t.Context())
	must(t, err)
	if p.Cursor != 0 || !p.FullRequired {
		t.Fatal("invalidated Full committed")
	}
	must(t, s.Sync(t.Context()))
}
