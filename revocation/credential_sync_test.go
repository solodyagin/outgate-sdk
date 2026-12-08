package revocation

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

func credentialSyncFixture(t *testing.T, handler http.HandlerFunc) (*CredentialSQLite, CredentialSyncConfig, *httptest.Server) {
	t.Helper()
	serverCert, clientCert, roots := syncTLS(t)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	t.Cleanup(server.Close)
	c := CredentialSQLiteConfig{Path: filepath.Join(t.TempDir(), "credentials.db"), ServiceID: "target", Epoch: [32]byte{1}, Owners: []string{"target", "peer"}, Capacity: 32, MaxBatch: 32}
	must(t, InitializeCredentialSQLite(t.Context(), c))
	store, err := OpenCredentialSQLite(t.Context(), c)
	must(t, err)
	t.Cleanup(func() { must(t, store.Close()) })
	return store, CredentialSyncConfig{Store: store, Endpoint: server.URL + "/outgate/revocations", TrustDomain: "outgate.test", ServerRoots: roots, Certificate: clientCert, GrantID: base64.RawURLEncoding.EncodeToString(make([]byte, 16)), CredentialExpiresAt: time.Now().Add(30 * time.Minute)}, server
}
func credentialSyncer(t *testing.T, c CredentialSyncConfig) *CredentialSynchronizer {
	t.Helper()
	s, err := NewCredentialSynchronizer(t.Context(), c)
	must(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		must(t, s.Shutdown(ctx))
	})
	return s
}
func credentialSyncResponse(r *http.Request, cursor uint64) v1.CredentialRevocationsResponse {
	now := time.Now().Unix()
	result := v1.CredentialRevocationsResponse{ServiceID: "target", Scope: "credential", Epoch: hex.EncodeToString(append([]byte{1}, make([]byte, 31)...)), Full: r.URL.Query().Get("cursor") == "", Cursor: v1.U64(cursor), ObservedAt: v1.U64(now), ValidUntil: v1.U64(now + 5), Entries: []v1.CredentialRevocationEntry{}}
	base, _ := strconv.ParseUint(r.URL.Query().Get("cursor"), 10, 64)
	result.BaseCursor = v1.U64(base)
	return result
}
func sendCredentialSync(w http.ResponseWriter, response v1.CredentialRevocationsResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(response)
}
func syncCredentialTarget() CredentialEntry {
	return CredentialEntry{Kind: "hmac_key_id", ServiceID: "peer", Value: "key-1"}
}

func TestCredentialSynchronizerMTLSFullDeltaPermanentMergeAndReopen(t *testing.T) {
	var calls atomic.Int32
	var mu sync.Mutex
	var fulls []bool
	store, c, _ := credentialSyncFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.URL.Query().Get("scope") != "credential" || r.Header.Get("X-Outgate-Deployment-Grant-ID") != base64.RawURLEncoding.EncodeToString(make([]byte, 16)) || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("request not authenticated/bound")
			w.WriteHeader(403)
			return
		}
		n := calls.Add(1)
		response := credentialSyncResponse(r, 1)
		if n >= 2 {
			response.Cursor = 2
		}
		if n == 2 {
			response.Entries = []CredentialEntry{syncCredentialTarget()}
		}
		mu.Lock()
		fulls = append(fulls, response.Full)
		mu.Unlock()
		sendCredentialSync(w, response)
	})
	s := credentialSyncer(t, c)
	if s.sync.interval != 2*time.Second || s.sync.timeout != 2*time.Second || s.sync.transport.Proxy != nil || !s.sync.transport.DisableKeepAlives || !s.sync.transport.DisableCompression || s.sync.transport.TLSClientConfig.RootCAs == c.ServerRoots {
		t.Fatal("unsafe/default transport configuration")
	}
	must(t, s.Sync(t.Context()))
	until, err := store.CheckCredential(t.Context(), syncCredentialTarget())
	must(t, err)
	if until.After(time.Now().Add(5 * time.Second)) {
		t.Fatal("freshness reset")
	}
	must(t, s.Sync(t.Context()))
	if _, err = store.CheckCredential(t.Context(), syncCredentialTarget()); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatal("authenticated Delta ignored", err)
	}
	other := syncCredentialTarget()
	other.ServiceID = "target"
	_, err = store.CheckCredential(t.Context(), other)
	must(t, err)
	must(t, s.Sync(t.Context())) // Empty heartbeat retains the permanent tombstone.
	if err = store.Apply(t.Context(), credentialUpdate(store.config, time.Now().UTC().Truncate(time.Second), 2)); !errors.Is(err, ErrInUse) {
		t.Fatal("external producer accepted")
	}
	must(t, s.Shutdown(t.Context()))
	must(t, store.Close())
	reopened, err := OpenCredentialSQLite(t.Context(), store.config)
	must(t, err)
	t.Cleanup(func() { must(t, reopened.Close()) })
	c.Store = reopened
	next := credentialSyncer(t, c)
	must(t, next.Sync(t.Context()))
	if _, err = reopened.CheckCredential(t.Context(), syncCredentialTarget()); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatal("Full omission/restart unrevoked")
	}
	must(t, s.Shutdown(t.Context()))
	mu.Lock()
	defer mu.Unlock()
	if len(fulls) != 4 || !fulls[0] || fulls[1] || fulls[2] || !fulls[3] {
		t.Fatal("wrong request positions", fulls)
	}
}

func TestCredentialSynchronizerFailuresRequireFreshFull(t *testing.T) {
	for _, fault := range []string{"status", "redirect", "partial", "not-modified", "user-scope", "wrong-service", "wrong-epoch", "gap", "wrong-full", "wrong-base", "rollback-cursor", "future", "stale", "overlong", "unknown-owner", "bad-serial", "malformed", "oversize", "chunked-oversize", "compressed", "missing-no-store", "duplicate-type", "wrong-type"} {
		t.Run(fault, func(t *testing.T) {
			var fail atomic.Bool
			var full atomic.Bool
			store, c, _ := credentialSyncFixture(t, func(w http.ResponseWriter, r *http.Request) {
				response := credentialSyncResponse(r, 1)
				if !fail.Load() {
					full.Store(response.Full)
					sendCredentialSync(w, response)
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
				case "not-modified":
					w.WriteHeader(304)
					return
				case "user-scope":
					response.Scope = "user"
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
				case "overlong":
					response.ValidUntil = response.ObservedAt + 6
				case "unknown-owner":
					response.Cursor = 2
					response.Entries = []CredentialEntry{{Kind: "service", ServiceID: "foreign"}}
				case "bad-serial":
					response.Cursor = 2
					response.Entries = []CredentialEntry{{Kind: "certificate_serial", ServiceID: "peer", Value: "01"}}
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				switch fault {
				case "malformed":
					_, _ = io.WriteString(w, "{\"scope\":\"credential\",\"scope\":\"credential\"}")
					return
				case "oversize":
					w.Header().Set("Content-Length", strconv.Itoa(v1.MaxRevocationBytes+1))
					_, _ = io.WriteString(w, strings.Repeat(" ", v1.MaxRevocationBytes+1))
					return
				case "chunked-oversize":
					w.WriteHeader(200)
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
					w.Header().Set("Content-Type", "text/plain")
				}
				_ = json.NewEncoder(w).Encode(response)
			})
			s := credentialSyncer(t, c)
			must(t, s.Sync(t.Context()))
			fail.Store(true)
			if err := s.Sync(t.Context()); !errors.Is(err, ErrUnavailable) || err.Error() != ErrUnavailable.Error() {
				t.Fatal("failed response admitted/leaked details", err)
			}
			position, err := store.Position(t.Context())
			must(t, err)
			if !position.FullRequired || position.Cursor != 1 {
				t.Fatal("failure committed/retained freshness")
			}
			if _, err = store.CheckCredential(t.Context(), syncCredentialTarget()); !errors.Is(err, ErrUnavailable) {
				t.Fatal("failure retained old allow")
			}
			fail.Store(false)
			must(t, s.Sync(t.Context()))
			if !full.Load() {
				t.Fatal("recovery skipped Full")
			}
		})
	}
}

type credentialBlockedRead struct {
	io.ReadCloser
	entered, release chan struct{}
	once             sync.Once
}

func (b *credentialBlockedRead) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered); <-b.release })
	return b.ReadCloser.Read(p)
}

func TestCredentialSynchronizerTimeoutRetainsActualReadAndCloseOwner(t *testing.T) {
	for _, block := range []string{"read", "close"} {
		t.Run(block, func(t *testing.T) {
			store, c, _ := credentialSyncFixture(t, func(w http.ResponseWriter, r *http.Request) { sendCredentialSync(w, credentialSyncResponse(r, 1)) })
			// Use the production budget for real TLS/SQL warmup and Full recovery.
			// The deliberately blocked I/O must still expire before snapshot freshness.
			c.Timeout = 2 * time.Second
			s := credentialSyncer(t, c)
			must(t, s.Sync(t.Context()))
			entered, release := make(chan struct{}), make(chan struct{})
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}()
			s.sync.client.Transport = syncRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				response, err := s.sync.transport.RoundTrip(r)
				if err == nil {
					if block == "read" {
						response.Body = &credentialBlockedRead{ReadCloser: response.Body, entered: entered, release: release}
					} else {
						response.Body = &syncBlockedClose{ReadCloser: response.Body, entered: entered, release: release}
					}
				}
				return response, err
			})
			done := make(chan error, 1)
			go func() { done <- s.Sync(t.Context()) }()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("I/O not entered")
			}
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				p, err := store.Position(t.Context())
				must(t, err)
				if p.FullRequired {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if _, err := store.CheckCredential(t.Context(), syncCredentialTarget()); !errors.Is(err, ErrUnavailable) {
				t.Fatal("deadline left old lease usable")
			}
			if _, err := NewCredentialSynchronizer(t.Context(), c); !errors.Is(err, ErrInUse) {
				t.Fatal("replacement source owner admitted")
			}
			if err := s.Sync(t.Context()); !errors.Is(err, ErrInUse) {
				t.Fatal("replacement attempt admitted")
			}
			if err := s.Run(t.Context()); !errors.Is(err, ErrInUse) {
				t.Fatal("Run overlapped live attempt")
			}
			if err := store.Close(); !errors.Is(err, ErrInUse) {
				t.Fatal("Close released live source")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("Shutdown ignored actual cleanup", err)
			}
			close(release)
			select {
			case err := <-done:
				if !errors.Is(err, ErrUnavailable) {
					t.Fatal("late response revived freshness")
				}
			case <-time.After(time.Second):
				t.Fatal("cleanup not joined")
			}
			must(t, s.Shutdown(t.Context()))
			next := credentialSyncer(t, c)
			must(t, next.Sync(t.Context()))
			must(t, s.Shutdown(t.Context()))
			_, err := store.CheckCredential(t.Context(), syncCredentialTarget())
			must(t, err)
		})
	}
}

func TestCredentialSynchronizerRunRecoveryAndNoOverlap(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	var calls, active, maximum atomic.Int32
	store, c, _ := credentialSyncFixture(t, func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := maximum.Load(); n > old && !maximum.CompareAndSwap(old, n); old = maximum.Load() {
		}
		calls.Add(1)
		if fail.Load() {
			<-r.Context().Done()
			return
		}
		sendCredentialSync(w, credentialSyncResponse(r, 1))
	})
	c.Interval = 100 * time.Millisecond
	c.Timeout = 50 * time.Millisecond
	s := credentialSyncer(t, c)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls.Load() < 2 {
		t.Fatal("Run did not poll after timeout")
	}
	if err := s.Sync(t.Context()); !errors.Is(err, ErrInUse) {
		t.Fatal("manual Sync overlapped Run")
	}
	fail.Store(false)
	for time.Now().Before(deadline) {
		p, err := store.Position(t.Context())
		must(t, err)
		if !p.FullRequired {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if p, err := store.Position(t.Context()); err != nil || p.FullRequired {
		t.Fatal("Run did not recover Full", err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run ignored cancel")
	}
	if _, err := store.CheckCredential(t.Context(), syncCredentialTarget()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Run exit left source usable")
	}
	if maximum.Load() > 1 {
		t.Fatal("overlapping actual requests")
	}
	must(t, s.Shutdown(t.Context()))
}

func TestCredentialSynchronizerInvalidationDuringFetchCannotRecoverFull(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	var once sync.Once
	store, c, _ := credentialSyncFixture(t, func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(entered); <-release })
		sendCredentialSync(w, credentialSyncResponse(r, 1))
	})
	s := credentialSyncer(t, c)
	done := make(chan error, 1)
	go func() { done <- s.Sync(t.Context()) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("fetch not entered")
	}
	store.Invalidate()
	release <- struct{}{}
	if err := <-done; !errors.Is(err, ErrUnavailable) {
		t.Fatal("late Full removed later failure", err)
	}
	p, err := store.Position(t.Context())
	must(t, err)
	if p.Cursor != 0 || !p.FullRequired {
		t.Fatal("in-flight invalidated Full committed")
	}
	must(t, s.Sync(t.Context()))
	_, err = store.CheckCredential(t.Context(), syncCredentialTarget())
	must(t, err)
}

func TestCredentialSynchronizerCredentialExpiryBoundsStoreWithoutFurtherFetch(t *testing.T) {
	store, c, _ := credentialSyncFixture(t, func(w http.ResponseWriter, r *http.Request) { sendCredentialSync(w, credentialSyncResponse(r, 1)) })
	c.CredentialExpiresAt = time.Now().Add(300 * time.Millisecond)
	s := credentialSyncer(t, c)
	must(t, s.Sync(t.Context()))
	until, err := store.CheckCredential(t.Context(), syncCredentialTarget())
	must(t, err)
	if until.After(c.CredentialExpiresAt) {
		t.Fatal("lease escaped source credential")
	}
	<-time.After(time.Until(c.CredentialExpiresAt) + 10*time.Millisecond)
	if _, err = store.CheckCredential(t.Context(), syncCredentialTarget()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("expired credential left source allow")
	}
	p, err := store.Position(t.Context())
	must(t, err)
	if !p.FullRequired {
		t.Fatal("expired source not fenced")
	}
}

func TestCredentialSynchronizerCloseAndSQLFailureDoNotCommit(t *testing.T) {
	for _, fault := range []string{"close", "sql"} {
		t.Run(fault, func(t *testing.T) {
			store, c, _ := credentialSyncFixture(t, func(w http.ResponseWriter, r *http.Request) {
				response := credentialSyncResponse(r, 1)
				response.Entries = []CredentialEntry{syncCredentialTarget()}
				sendCredentialSync(w, response)
			})
			s := credentialSyncer(t, c)
			if fault == "sql" {
				_, err := store.db.Exec("CREATE TRIGGER reject_update BEFORE UPDATE ON credential_metadata BEGIN SELECT RAISE(FAIL,'blocked'); END")
				must(t, err)
			} else {
				s.sync.client.Transport = syncRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					response, err := s.sync.transport.RoundTrip(r)
					if err == nil {
						response.Body = syncCloseError{response.Body}
					}
					return response, err
				})
			}
			if err := s.Sync(t.Context()); !errors.Is(err, ErrUnavailable) {
				t.Fatal("failed cleanup/write admitted response")
			}
			p, err := store.Position(t.Context())
			must(t, err)
			if p.Cursor != 0 || !p.FullRequired {
				t.Fatal("failed transaction changed cursor")
			}
			var count int
			must(t, store.db.QueryRow("SELECT count(*) FROM credential_revoked").Scan(&count))
			if count != 0 {
				t.Fatal("failed transaction left tombstones")
			}
		})
	}
}

func TestCredentialSynchronizerTrustAndConfig(t *testing.T) {
	_, c, _ := credentialSyncFixture(t, func(w http.ResponseWriter, r *http.Request) { sendCredentialSync(w, credentialSyncResponse(r, 1)) })
	for _, modify := range []func(*CredentialSyncConfig){
		func(c *CredentialSyncConfig) { c.Store = nil }, func(c *CredentialSyncConfig) { c.Endpoint = "http://gateway.test/outgate/revocations" }, func(c *CredentialSyncConfig) { c.Endpoint += "?scope=credential" }, func(c *CredentialSyncConfig) { c.Endpoint += "#fragment" },
		func(c *CredentialSyncConfig) { c.ServerRoots = nil }, func(c *CredentialSyncConfig) { c.GrantID = "secret" }, func(c *CredentialSyncConfig) { c.TrustDomain = "other.test" }, func(c *CredentialSyncConfig) { c.Interval = 3 * time.Second }, func(c *CredentialSyncConfig) { c.Interval = time.Second }, func(c *CredentialSyncConfig) { c.Timeout = 3 * time.Second }, func(c *CredentialSyncConfig) { c.CredentialExpiresAt = time.Now().Add(-time.Second) }, func(c *CredentialSyncConfig) { c.Certificate.PrivateKey = nil },
	} {
		invalid := c
		modify(&invalid)
		if owner, err := NewCredentialSynchronizer(t.Context(), invalid); err == nil {
			_ = owner.Shutdown(t.Context())
			t.Fatal("invalid config accepted")
		}
	}
	_, _, wrongRoots := syncTLS(t)
	c.ServerRoots = wrongRoots
	s := credentialSyncer(t, c)
	if err := s.Sync(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("unknown server CA accepted")
	}
}
