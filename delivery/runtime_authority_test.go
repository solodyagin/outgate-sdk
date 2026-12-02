package delivery

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-sdk/revocation"
)

func runtimeState(f fixture) AuthorityState {
	end := time.Now().Add(time.Minute)
	return AuthorityState{Binding: f.binding, PeerSPKI: sha256.Sum256([]byte("test-peer")), Key: Key{ID: f.key.ID, Secret: append([]byte(nil), f.key.Secret...)}, SessionID: "session-1", SessionExpiresAt: end, GrantExpiresAt: end, KeyExpiresAt: end, KeyHealthyUntil: end, ReplayReadyUntil: end, SessionActive: true, GrantActive: true, PolicyAllowed: true}
}

func TestRuntimeAuthorityBindingAndRenewal(t *testing.T) {
	for _, mode := range []string{"grant", "session", "policy", "binding", "peer", "key ID", "key bytes", "session replaced", "zero session", "zero grant expiry", "expired key", "key health", "replay readiness", "lookup failure", "user revoked", "user stale", "user missing"} {
		t.Run(mode, func(t *testing.T) {
			user := mode == "user revoked" || mode == "user stale" || mode == "user missing"
			f := setupAt(t, httpsig.Gateway, user, time.Now())
			meta := f.signed(t, f.request)
			verified, err := f.verifier.Verify(meta, f.key, f.binding, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			peer := inboundHTTP(t, f).TLS
			peer.VerifiedChains[0][0].RawSubjectPublicKeyInfo = []byte("test-peer")
			state := runtimeState(f)
			acceptedKey := Key{ID: f.key.ID, Secret: append([]byte(nil), f.key.Secret...)}
			var lookupErr error
			userUntil := time.Now().Add(time.Minute)
			runtime := RuntimeAuthorityConfig{Lookup: func(_ context.Context, q AuthorityQuery) (AuthorityState, error) {
				if q.Binding != f.binding || q.Method != meta.Method || q.RawURI != meta.RawURI || q.HasUser != user {
					t.Error("lost original coordinates")
				}
				if user && (q.Identity.SessionID == "" || q.Identity.TokenID == "" || q.Identity.Issuer == "") {
					t.Error("lost user identity")
				}
				return state, lookupErr
			}, CheckUser: func(_ context.Context, identity delegation.Identity) (time.Time, error) {
				expected, _ := verified.Identity()
				if identity != expected {
					t.Error("user identity changed")
				}
				return userUntil, nil
			}}
			cfg := renewalHandlerConfig(t, f)
			cfg.BindRenewal = nil
			cfg, err = BindRuntimeRenewal(cfg, runtime)
			if err != nil {
				t.Fatal(err)
			}
			authority, err := cfg.BindRenewal(t.Context(), peer, meta, verified, f.key)
			if err != nil {
				t.Fatal(err)
			}
			original := authority.ExpiresAt
			if authority.FreshUntil.IsZero() || authority.FreshUntil.After(time.Now().Add(5*time.Second)) {
				t.Fatal("invalid initial freshness")
			}
			// Mutable input key storage is not retained by the renewal closure.
			f.key.Secret[0] ^= 1
			if _, err := authority.Check(t.Context()); err != nil {
				t.Fatal("retained mutable accepted key", err)
			}
			switch mode {
			case "grant":
				state.GrantActive = false
			case "session":
				state.SessionActive = false
			case "policy":
				state.PolicyAllowed = false
			case "binding":
				state.Binding.Version = "replacement"
			case "peer":
				state.PeerSPKI[0] ^= 1
			case "key ID":
				state.Key.ID = "replacement"
			case "key bytes":
				state.Key.Secret[0] ^= 1
			case "session replaced":
				state.SessionID = "replacement"
			case "zero session":
				state.SessionID = ""
			case "zero grant expiry":
				state.GrantExpiresAt = time.Time{}
			case "expired key":
				state.KeyExpiresAt = time.Now().Add(-time.Second)
			case "key health":
				state.KeyHealthyUntil = time.Time{}
			case "replay readiness":
				state.ReplayReadyUntil = time.Now().Add(-time.Second)
			case "lookup failure":
				lookupErr = ErrUnavailable
			case "user revoked", "user stale":
				userUntil = time.Now().Add(-time.Second)
			case "user missing":
				runtime.CheckUser = nil
				fresh := renewalHandlerConfig(t, f)
				fresh.BindRenewal = nil
				fresh, err = BindRuntimeRenewal(fresh, runtime)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = fresh.BindRenewal(t.Context(), peer, meta, verified, state.Key); !errors.Is(err, ErrUnavailable) {
					t.Fatal("missing user authority accepted", err)
				}
				return
			}
			if _, err := authority.Check(t.Context()); err == nil {
				t.Fatal("revoked authority renewed")
			}
			if authority.ExpiresAt != original {
				t.Fatal("hard bound changed")
			}
			if mode != "session replaced" {
				if _, err := cfg.BindRenewal(t.Context(), peer, meta, verified, acceptedKey); err == nil {
					t.Fatal("invalid initial state accepted")
				}
			}
		})
	}
}

func TestRuntimeAuthorityConfig(t *testing.T) {
	f := setupAt(t, httpsig.Gateway, false, time.Now())
	for _, mode := range []string{"lookup", "override", "pool", "native", "zero pool"} {
		cfg := renewalHandlerConfig(t, f)
		cfg.BindRenewal = nil
		runtime := RuntimeAuthorityConfig{Lookup: func(context.Context, AuthorityQuery) (AuthorityState, error) { return runtimeState(f), nil }}
		switch mode {
		case "lookup":
			runtime.Lookup = nil
		case "override":
			cfg.BindRenewal = renewalHandlerConfig(t, f).BindRenewal
		case "pool":
			cfg.Renewal = nil
		case "native":
			cfg.NativeExpiry = false
		case "zero pool":
			cfg.Renewal = &SecurityRenewal{}
		}
		if _, err := BindRuntimeRenewal(cfg, runtime); err == nil {
			t.Fatal("accepted invalid config", mode)
		}
	}
}

func TestRuntimeAuthoritySignedReverseHTTP3(t *testing.T) {
	f := setupAt(t, httpsig.Gateway, false, time.Now())
	cfg := renewalHandlerConfig(t, f)
	cfg.BindRenewal = nil
	var revoked atomic.Bool
	var checks, prepares, commits, dispatches atomic.Int32
	cfg.Prepare = func(context.Context, *tls.ConnectionState, httpsig.Request) (Key, Binding, error) {
		prepares.Add(1)
		return f.key, f.binding, nil
	}
	cfg.ReplayStore = replayFunc(func(context.Context, httpsig.Reservation) error { commits.Add(1); return nil })
	cfg, err := BindRuntimeRenewal(cfg, RuntimeAuthorityConfig{Lookup: func(_ context.Context, q AuthorityQuery) (AuthorityState, error) {
		checks.Add(1)
		state := runtimeState(f)
		state.PeerSPKI = q.PeerSPKI
		state.GrantActive = !revoked.Load()
		return state, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewManagedHandler(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatches.Add(1)
		_, _ = io.WriteString(w, "data: alive\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	if err != nil {
		t.Fatal(err)
	}
	client, origin := renewalReverseClient(t, h)
	response := sendRenewalRequest(t, client, origin, inboundHTTP(t, f))
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal(response.Status)
	}
	revoked.Store(true)
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Fatal("revoked stream completed normally")
	}
	if err := h.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if checks.Load() < 2 || prepares.Load() != 1 || commits.Load() != 1 || dispatches.Load() != 1 || cfg.Renewal.Active() != 0 {
		t.Fatal("repeated admission or missing recheck/cleanup")
	}
}

func TestRuntimeAuthorityRetainsBoundsAndInitialFreshness(t *testing.T) {
	f := setupAt(t, httpsig.Gateway, false, time.Now())
	meta := f.signed(t, f.request)
	verified, err := f.verifier.Verify(meta, f.key, f.binding, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	peer := inboundHTTP(t, f).TLS
	peer.VerifiedChains[0][0].RawSubjectPublicKeyInfo = []byte("test-peer")
	state := runtimeState(f)
	original := time.Now().Add(400 * time.Millisecond)
	state.SessionExpiresAt = original
	fresh := time.Now().Add(80 * time.Millisecond)
	state.ReplayReadyUntil = fresh
	var lookups int
	cfg := renewalHandlerConfig(t, f)
	cfg.BindRenewal = nil
	cfg, err = BindRuntimeRenewal(cfg, RuntimeAuthorityConfig{Lookup: func(context.Context, AuthorityQuery) (AuthorityState, error) { lookups++; return state, nil }})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := cfg.BindRenewal(t.Context(), peer, meta, verified, f.key)
	if err != nil {
		t.Fatal(err)
	}
	if !authority.ExpiresAt.Equal(original) || !authority.FreshUntil.Equal(fresh) {
		t.Fatal("lost initial bounds")
	}
	state.SessionExpiresAt = time.Now().Add(time.Hour)
	state.ReplayReadyUntil = time.Now().Add(time.Hour)
	until, err := authority.Check(t.Context())
	if err != nil || until.After(original) {
		t.Fatal("renewal extended original hard bound", err)
	}
	before := lookups
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := authority.Check(ctx); err == nil || lookups != before {
		t.Fatal("canceled check performed lookup")
	}
	// The handler must enforce the binder's initial freshness before first renewal.
	cfg.BindRenewal = func(context.Context, *tls.ConnectionState, httpsig.Request, Verified, Key) (RenewalAuthority, error) {
		return RenewalAuthority{ExpiresAt: original, FreshUntil: time.Now().Add(40 * time.Millisecond), Check: func(ctx context.Context) (time.Time, error) { <-ctx.Done(); return time.Time{}, ctx.Err() }}, nil
	}
	start := time.Now()
	h, err := NewManagedHandler(cfg, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	if err != nil {
		t.Fatal(err)
	}
	w := &renewalWriter{ResponseRecorder: httptest.NewRecorder(), aborted: make(chan struct{})}
	h.ServeHTTP(w, inboundHTTP(t, f))
	if time.Since(start) > 250*time.Millisecond {
		t.Fatal("initial freshness ignored")
	}
	waitRenewal(t, w.aborted)
}

func TestRuntimeAuthorityDurableUserRevocation(t *testing.T) {
	f := setupAt(t, httpsig.Gateway, true, time.Now())
	dbConfig := revocation.SQLiteConfig{Path: filepath.Join(t.TempDir(), "user-revocations.db"), ServiceID: f.binding.Target, Epoch: [32]byte{1}, Capacity: 8, MaxBatch: 8}
	if err := revocation.InitializeSQLite(t.Context(), dbConfig); err != nil {
		t.Fatal(err)
	}
	store, err := revocation.OpenSQLite(t.Context(), dbConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now()
	snapshot := revocation.Update{Epoch: dbConfig.Epoch, Cursor: 1, Full: true, ObservedAt: now, ValidUntil: now.Add(20 * time.Second)}
	if err := store.Apply(t.Context(), snapshot); err != nil {
		t.Fatal(err)
	}
	cfg := renewalHandlerConfig(t, f)
	cfg.BindRenewal = nil
	var prepares, commits, dispatches atomic.Int32
	cfg.Prepare = func(context.Context, *tls.ConnectionState, httpsig.Request) (Key, Binding, error) {
		prepares.Add(1)
		return f.key, f.binding, nil
	}
	cfg.ReplayStore = replayFunc(func(context.Context, httpsig.Reservation) error { commits.Add(1); return nil })
	cfg, err = BindRuntimeRenewal(cfg, RuntimeAuthorityConfig{Lookup: func(_ context.Context, q AuthorityQuery) (AuthorityState, error) {
		state := runtimeState(f)
		state.PeerSPKI = q.PeerSPKI
		return state, nil
	}, CheckUser: store.CheckUser})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewManagedHandler(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatches.Add(1)
		_, _ = io.WriteString(w, "data: alive\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	if err != nil {
		t.Fatal(err)
	}
	client, origin := renewalReverseClient(t, h)
	response := sendRenewalRequest(t, client, origin, inboundHTTP(t, f))
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal(response.Status)
	}
	signed := f.signed(t, f.request)
	verified, err := f.verifier.Verify(signed, f.key, f.binding, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	id, _ := verified.Identity()
	now = time.Now()
	delta := revocation.Update{Epoch: dbConfig.Epoch, BaseCursor: 1, Cursor: 2, ObservedAt: now, ValidUntil: now.Add(20 * time.Second), Entries: []revocation.Entry{{Kind: "sid", Issuer: id.Issuer, Value: id.SessionID, ExpiresAt: id.ExpiresAt}}}
	if err := store.Apply(t.Context(), delta); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Fatal("durable revocation did not reset native stream")
	}
	if err := h.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if prepares.Load() != 1 || commits.Load() != 1 || dispatches.Load() != 1 || cfg.Renewal.Active() != 0 {
		t.Fatal("repeated admission or leaked owner")
	}
}
