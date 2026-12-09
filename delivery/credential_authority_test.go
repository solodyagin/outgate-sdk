package delivery

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-sdk/revocation"
)

const credentialCallerGrant = "AAAAAAAAAAAAAAAAAAAAAA"
const credentialRecipientGrant = "AQEBAQEBAQEBAQEBAQEBAQ"

func credentialDeliveryFixture(t *testing.T) fixture {
	t.Helper()
	f := setupAt(t, httpsig.Gateway, false, time.Now())
	f.binding.GrantID = credentialCallerGrant
	for n := range f.request.Headers {
		if f.request.Headers[n][0] == "x-outgate-deployment-grant-id" {
			f.request.Headers[n][1] = credentialCallerGrant
		}
	}
	return f
}
func credentialDeliveryState() CredentialAuthorityState {
	return CredentialAuthorityState{PeerOwner: "gateway-peer", SignerOwner: "gateway-signer", RecipientSPKI: sha256.Sum256([]byte("recipient-spki")), RecipientSerial: "71ab", RecipientGrantID: credentialRecipientGrant, RecipientCertificateExpiresAt: time.Now().Add(time.Minute), RecipientGrantExpiresAt: time.Now().Add(time.Minute)}
}
func credentialDeliveryStore(t *testing.T) (*revocation.CredentialSQLite, revocation.CredentialSQLiteConfig) {
	t.Helper()
	c := revocation.CredentialSQLiteConfig{Path: filepath.Join(t.TempDir(), "credentials.db"), ServiceID: "target-service", Epoch: [32]byte{1}, Owners: []string{"target-service", "caller-service", "gateway-peer", "gateway-signer"}, Capacity: 128, MaxBatch: 128}
	if err := revocation.InitializeCredentialSQLite(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	store, err := revocation.OpenCredentialSQLite(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	credentialDeliveryUpdate(t, store, c, 1, true)
	return store, c
}
func credentialDeliveryUpdate(t *testing.T, store *revocation.CredentialSQLite, c revocation.CredentialSQLiteConfig, cursor uint64, full bool, entries ...revocation.CredentialEntry) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	u := revocation.CredentialUpdate{Epoch: c.Epoch, Full: full, Cursor: cursor, ObservedAt: now, ValidUntil: now.Add(5 * time.Second), Entries: entries}
	if !full {
		u.BaseCursor = cursor - 1
	}
	if err := store.Apply(t.Context(), u); err != nil {
		t.Fatal(err)
	}
}
func credentialDeliveryConfig(t *testing.T, f fixture, lookup func(context.Context, AuthorityQuery) (AuthorityState, error), check func(context.Context, revocation.CredentialEntry) (time.Time, error)) HandlerConfig {
	t.Helper()
	cfg := renewalHandlerConfig(t, f)
	cfg.BindRenewal = nil
	var err error
	cfg.Renewal, err = NewSecurityRenewal(RenewalOptions{MaxActive: 1, Interval: 100 * time.Millisecond, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = BindRuntimeRenewal(cfg, RuntimeAuthorityConfig{Lookup: lookup, CheckCredential: check})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestCredentialAuthorityExactTargetsAndDurableRevocations(t *testing.T) {
	for _, mode := range []string{"peer spki", "peer serial", "signing key", "caller grant", "recipient spki", "recipient serial", "recipient grant", "peer service", "signer service", "caller service", "recipient service"} {
		t.Run(mode, func(t *testing.T) {
			f := credentialDeliveryFixture(t)
			store, c := credentialDeliveryStore(t)
			peer := inboundHTTP(t, f).TLS
			peer.VerifiedChains[0][0].RawSubjectPublicKeyInfo = []byte("peer-spki")
			peer.VerifiedChains[0][0].SerialNumber = big.NewInt(41)
			meta := f.signed(t, f.request)
			verified, err := f.verifier.Verify(meta, f.key, f.binding, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			state := runtimeState(f)
			state.PeerSPKI = sha256.Sum256([]byte("peer-spki"))
			state.Credentials = credentialDeliveryState()
			cfg := credentialDeliveryConfig(t, f, func(_ context.Context, q AuthorityQuery) (AuthorityState, error) {
				if q.PeerCertificateSerial != "29" {
					t.Error("lost verified serial")
				}
				return state, nil
			}, store.CheckCredentialFreshness)
			authority, err := cfg.BindRenewal(t.Context(), peer, meta, verified, f.key)
			if err != nil {
				t.Fatal(err)
			}
			position, err := store.Position(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !authority.FreshUntil.Equal(position.ValidUntil) {
				t.Fatal("source freshness was reset/ignored")
			}
			targets := map[string]revocation.CredentialEntry{
				"peer spki":        {Kind: "spki_sha256", ServiceID: "gateway-peer", Value: hex.EncodeToString(state.PeerSPKI[:])},
				"peer serial":      {Kind: "certificate_serial", ServiceID: "gateway-peer", Value: "29"},
				"signing key":      {Kind: "hmac_key_id", ServiceID: "gateway-signer", Value: f.key.ID},
				"caller grant":     {Kind: "grant_id", ServiceID: f.binding.Caller, Value: credentialCallerGrant},
				"recipient spki":   {Kind: "spki_sha256", ServiceID: f.binding.Target, Value: hex.EncodeToString(state.Credentials.RecipientSPKI[:])},
				"recipient serial": {Kind: "certificate_serial", ServiceID: f.binding.Target, Value: "71ab"},
				"recipient grant":  {Kind: "grant_id", ServiceID: f.binding.Target, Value: credentialRecipientGrant},
				"peer service":     {Kind: "service", ServiceID: "gateway-peer"}, "signer service": {Kind: "service", ServiceID: "gateway-signer"},
				"caller service": {Kind: "service", ServiceID: f.binding.Caller}, "recipient service": {Kind: "service", ServiceID: f.binding.Target},
			}
			credentialDeliveryUpdate(t, store, c, 2, false, targets[mode])
			if _, err = authority.Check(t.Context()); !errors.Is(err, ErrForbidden) {
				t.Fatal("revoked incoming credential allowed", mode, err)
			}
			if _, err = cfg.BindRenewal(t.Context(), peer, meta, verified, f.key); !errors.Is(err, ErrForbidden) {
				t.Fatal("revoked credential allowed initial admission", err)
			}
		})
	}
}

func TestCredentialAuthorityIncompleteAndReplacedStateFailsClosed(t *testing.T) {
	for _, mode := range []string{"missing", "peer owner", "signer owner", "recipient spki", "recipient serial", "recipient grant", "certificate expiry", "grant expiry", "zero checker lease", "overlong checker lease", "checker unavailable", "context"} {
		t.Run(mode, func(t *testing.T) {
			f := credentialDeliveryFixture(t)
			peer := inboundHTTP(t, f).TLS
			peer.VerifiedChains[0][0].RawSubjectPublicKeyInfo = []byte("peer")
			peer.VerifiedChains[0][0].SerialNumber = big.NewInt(1)
			meta := f.signed(t, f.request)
			verified, err := f.verifier.Verify(meta, f.key, f.binding, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			state := runtimeState(f)
			state.PeerSPKI = sha256.Sum256([]byte("peer"))
			state.Credentials = credentialDeliveryState()
			bad := false
			check := func(context.Context, revocation.CredentialEntry) (time.Time, error) {
				if bad {
					switch mode {
					case "zero checker lease":
						return time.Time{}, nil
					case "overlong checker lease":
						return time.Now().Add(time.Hour), nil
					case "checker unavailable":
						return time.Time{}, revocation.ErrUnavailable
					}
				}
				return time.Now().Add(4 * time.Second), nil
			}
			cfg := credentialDeliveryConfig(t, f, func(context.Context, AuthorityQuery) (AuthorityState, error) { return state, nil }, check)
			authority, err := cfg.BindRenewal(t.Context(), peer, meta, verified, f.key)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "missing":
				state.Credentials = CredentialAuthorityState{}
			case "peer owner":
				state.Credentials.PeerOwner = "other-peer"
			case "signer owner":
				state.Credentials.SignerOwner = "other-signer"
			case "recipient spki":
				state.Credentials.RecipientSPKI[0] ^= 1
			case "recipient serial":
				state.Credentials.RecipientSerial = "22"
			case "recipient grant":
				state.Credentials.RecipientGrantID = "AgICAgICAgICAgICAgICAg"
			case "certificate expiry":
				state.Credentials.RecipientCertificateExpiresAt = time.Now().Add(-time.Second)
			case "grant expiry":
				state.Credentials.RecipientGrantExpiresAt = time.Time{}
			}
			bad = true
			ctx := t.Context()
			if mode == "context" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err = authority.Check(ctx); err == nil {
				t.Fatal("incomplete/replaced credential state allowed")
			}
		})
	}
}

func TestCredentialAuthorityRetainsOriginalRecipientBounds(t *testing.T) {
	f := credentialDeliveryFixture(t)
	peer := inboundHTTP(t, f).TLS
	peer.VerifiedChains[0][0].RawSubjectPublicKeyInfo = []byte("peer")
	peer.VerifiedChains[0][0].SerialNumber = big.NewInt(1)
	meta := f.signed(t, f.request)
	verified, err := f.verifier.Verify(meta, f.key, f.binding, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	state := runtimeState(f)
	state.PeerSPKI = sha256.Sum256([]byte("peer"))
	state.Credentials = credentialDeliveryState()
	original := time.Now().Add(400 * time.Millisecond)
	state.Credentials.RecipientCertificateExpiresAt = original
	cfg := credentialDeliveryConfig(t, f, func(context.Context, AuthorityQuery) (AuthorityState, error) { return state, nil }, func(context.Context, revocation.CredentialEntry) (time.Time, error) {
		return time.Now().Add(4 * time.Second), nil
	})
	authority, err := cfg.BindRenewal(t.Context(), peer, meta, verified, f.key)
	if err != nil {
		t.Fatal(err)
	}
	if !authority.ExpiresAt.Equal(original) || authority.FreshUntil.After(original) {
		t.Fatal("original local certificate bound lost")
	}
	state.Credentials.RecipientCertificateExpiresAt = time.Now().Add(time.Hour)
	until, err := authority.Check(t.Context())
	if err != nil || until.After(original) {
		t.Fatal("recipient expiry extended", err)
	}
	state.Credentials.RecipientGrantExpiresAt = time.Now().Add(200 * time.Millisecond)
	tighter, err := authority.Check(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	state.Credentials.RecipientGrantExpiresAt = time.Now().Add(time.Hour)
	until, err = authority.Check(t.Context())
	if err != nil || until.After(tighter) {
		t.Fatal("shorter hard bound revived", err)
	}
}

func TestCredentialAuthorityNativeReverseHTTP3RevocationAndUnavailable(t *testing.T) {
	for _, mode := range []string{"signer revoke", "caller grant revoke", "recipient grant revoke", "source unavailable", "blocked lookup"} {
		t.Run(mode, func(t *testing.T) {
			f := credentialDeliveryFixture(t)
			store, c := credentialDeliveryStore(t)
			var prepares, commits, dispatches atomic.Int32
			handlerDone := make(chan struct{})
			var block atomic.Bool
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			defer close(release)
			cfg := credentialDeliveryConfig(t, f, func(_ context.Context, q AuthorityQuery) (AuthorityState, error) {
				if block.Load() {
					once.Do(func() { close(entered) })
					<-release
				}
				state := runtimeState(f)
				state.PeerSPKI = q.PeerSPKI
				state.Credentials = credentialDeliveryState()
				return state, nil
			}, store.CheckCredentialFreshness)
			prepare := cfg.Prepare
			cfg.Prepare = func(ctx context.Context, peer *tls.ConnectionState, meta httpsig.Request) (Key, Binding, error) {
				prepares.Add(1)
				return prepare(ctx, peer, meta)
			}
			cfg.ReplayStore = replayFunc(func(context.Context, httpsig.Reservation) error { commits.Add(1); return nil })
			h, err := NewManagedHandler(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dispatches.Add(1)
				_, _ = io.WriteString(w, "data: alive\n\n")
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				close(handlerDone)
			}))
			if err != nil {
				t.Fatal(err)
			}
			client, origin := renewalReverseClient(t, h)
			response := sendRenewalRequest(t, client, origin, inboundHTTP(t, f))
			defer response.Body.Close()
			if response.StatusCode != 200 {
				data, _ := io.ReadAll(response.Body)
				t.Fatal(response.Status, string(data))
			}
			// Survive the original one-second Authorize lease via actual renewal.
			time.Sleep(1200 * time.Millisecond)
			select {
			case <-handlerDone:
				t.Fatal("exchange expired before credential failure")
			default:
			}
			start := time.Now()
			switch mode {
			case "signer revoke":
				credentialDeliveryUpdate(t, store, c, 2, false, revocation.CredentialEntry{Kind: "hmac_key_id", ServiceID: "gateway-signer", Value: f.key.ID})
			case "caller grant revoke":
				credentialDeliveryUpdate(t, store, c, 2, false, revocation.CredentialEntry{Kind: "grant_id", ServiceID: f.binding.Caller, Value: credentialCallerGrant})
			case "recipient grant revoke":
				credentialDeliveryUpdate(t, store, c, 2, false, revocation.CredentialEntry{Kind: "grant_id", ServiceID: f.binding.Target, Value: credentialRecipientGrant})
			case "source unavailable":
				store.Invalidate()
			case "blocked lookup":
				block.Store(true)
				select {
				case <-entered:
				case <-time.After(2 * time.Second):
					t.Fatal("lookup not entered")
				}
			}
			data, readErr := io.ReadAll(response.Body)
			if readErr == nil || len(data) > 65536 || time.Since(start) > 5*time.Second {
				t.Fatal("credential failure did not reset native stream within5s", readErr, time.Since(start))
			}
			if mode == "blocked lookup" {
				if cfg.Renewal.Active() != 1 {
					t.Fatal("blocked checker released actual owner")
				}
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
				if err = h.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("Shutdown ignored blocked checker", err)
				}
				cancel()
				release <- struct{}{}
			}
			if err = h.Shutdown(t.Context()); err != nil {
				t.Fatal(err)
			}
			if prepares.Load() != 1 || commits.Load() != 1 || dispatches.Load() != 1 || cfg.Renewal.Active() != 0 {
				t.Fatal("repeated admission/nonce/dispatch or leaked owner")
			}
		})
	}
}

func TestCredentialAuthorityDenialPrecedesReplayAndDispatch(t *testing.T) {
	f := credentialDeliveryFixture(t)
	store, c := credentialDeliveryStore(t)
	credentialDeliveryUpdate(t, store, c, 2, false, revocation.CredentialEntry{Kind: "grant_id", ServiceID: f.binding.Caller, Value: credentialCallerGrant})
	var commits, dispatches atomic.Int32
	cfg := credentialDeliveryConfig(t, f, func(_ context.Context, q AuthorityQuery) (AuthorityState, error) {
		state := runtimeState(f)
		state.PeerSPKI = q.PeerSPKI
		state.Credentials = credentialDeliveryState()
		return state, nil
	}, store.CheckCredentialFreshness)
	cfg.ReplayStore = replayFunc(func(context.Context, httpsig.Reservation) error { commits.Add(1); return nil })
	h, err := NewManagedHandler(cfg, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { dispatches.Add(1) }))
	if err != nil {
		t.Fatal(err)
	}
	request := inboundHTTP(t, f)
	request.TLS.VerifiedChains[0][0].RawSubjectPublicKeyInfo = []byte("peer")
	request.TLS.VerifiedChains[0][0].SerialNumber = big.NewInt(1)
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, request)
	if recorder.Code != 403 || commits.Load() != 0 || dispatches.Load() != 0 {
		t.Fatal("credential denial charged replay/dispatched", recorder.Code)
	}
	if err = h.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialAuthorityRequiresCheckerAndCanonicalPeerSerial(t *testing.T) {
	f := credentialDeliveryFixture(t)
	meta := f.signed(t, f.request)
	verified, err := f.verifier.Verify(meta, f.key, f.binding, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	peer := inboundHTTP(t, f).TLS
	peer.VerifiedChains[0][0].RawSubjectPublicKeyInfo = []byte("peer")
	lookup := func(_ context.Context, q AuthorityQuery) (AuthorityState, error) {
		state := runtimeState(f)
		state.PeerSPKI = q.PeerSPKI
		state.Credentials = credentialDeliveryState()
		return state, nil
	}
	cfg := credentialDeliveryConfig(t, f, lookup, nil)
	if _, err = cfg.BindRenewal(t.Context(), peer, meta, verified, f.key); !errors.Is(err, ErrUnavailable) {
		t.Fatal("credential evidence ignored without checker")
	}
	checker := func(context.Context, revocation.CredentialEntry) (time.Time, error) {
		return time.Now().Add(time.Second), nil
	}
	cfg = credentialDeliveryConfig(t, f, lookup, checker)
	for _, serial := range []*big.Int{nil, big.NewInt(0), big.NewInt(-1), new(big.Int).Lsh(big.NewInt(1), 1024)} {
		peer.VerifiedChains[0][0].SerialNumber = serial
		if _, err = cfg.BindRenewal(t.Context(), peer, meta, verified, f.key); !errors.Is(err, ErrUnavailable) {
			t.Fatal("unrepresentable serial allowed")
		}
	}
}
