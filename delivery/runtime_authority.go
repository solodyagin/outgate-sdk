package delivery

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"net/http"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/httpsig"
)

// AuthorityQuery contains verified original request coordinates, never key
// secrets or JWT bytes. Lookup must resolve these exact coordinates using
// trusted state, without selecting another registration or charging admission.
type AuthorityQuery struct {
	Binding        Binding
	PeerSPKI       [32]byte
	Method, RawURI string
	Identity       delegation.Identity
	HasUser        bool
}

// AuthorityState is a coherent current snapshot for AuthorityQuery. The runtime
// owns the backend, current key health, durable replay recovery/readiness and
// registration/grant/policy checks. Zero values fail closed. Deadlines describe
// actual authority, not cache presence. Keys must remain immutable during Lookup
// and validation; the binder retains only a fixed-size key fingerprint.
type AuthorityState struct {
	Binding                                        Binding
	PeerSPKI                                       [32]byte
	Key                                            Key
	SessionID                                      string
	SessionExpiresAt, GrantExpiresAt, KeyExpiresAt time.Time
	KeyHealthyUntil, ReplayReadyUntil              time.Time
	SessionActive, GrantActive, PolicyAllowed      bool
}

type RuntimeAuthorityConfig struct {
	Lookup func(context.Context, AuthorityQuery) (AuthorityState, error)
	// CheckUser checks the exact verified issuer/sid/jti and key revocation state.
	// Required for user deliveries; nil allows background deliveries only.
	CheckUser func(context.Context, delegation.Identity) (time.Time, error)
}

// BindRuntimeRenewal installs a renewal binder without replacing Prepare or
// Authorize. It requires explicit renewal/native expiry and rejects overrides.
// This is an enforcement adapter, not a revocation synchronization backend.
// Callbacks must honor cancellation; keep their stores alive through Shutdown.
func BindRuntimeRenewal(config HandlerConfig, runtime RuntimeAuthorityConfig) (HandlerConfig, error) {
	if runtime.Lookup == nil || config.BindRenewal != nil || config.Renewal == nil || !config.NativeExpiry {
		return HandlerConfig{}, ErrDelivery
	}
	config.BindRenewal = func(ctx context.Context, peer *tls.ConnectionState, meta httpsig.Request, verified Verified, key Key) (RenewalAuthority, error) {
		now := time.Now()
		certUntil, err := peerCertificateDeadlineSafe(peer, now)
		if err != nil {
			return RenewalAuthority{}, err
		}
		if len(peer.VerifiedChains[0][0].RawSubjectPublicKeyInfo) == 0 || len(key.Secret) < 32 || key.ID == "" {
			return RenewalAuthority{}, ErrDelivery
		}
		query := AuthorityQuery{Binding: verified.Binding(), PeerSPKI: sha256.Sum256(peer.VerifiedChains[0][0].RawSubjectPublicKeyInfo), Method: meta.Method, RawURI: meta.RawURI}
		fingerprint := sha256.Sum256(key.Secret)
		keyID := key.ID
		identity, user := verified.Identity()
		query.Identity, query.HasUser = identity, user
		hard := certUntil
		if user {
			hard = minTime(hard, identity.ExpiresAt)
			if runtime.CheckUser == nil {
				return RenewalAuthority{}, ErrUnavailable
			}
		}
		var sessionID string
		check := func(ctx context.Context) (time.Time, error) {
			if err := ctx.Err(); err != nil {
				return time.Time{}, err
			}
			state, err := runtime.Lookup(ctx, query)
			if err != nil {
				return time.Time{}, err
			}
			if !state.SessionActive || !state.GrantActive || !state.PolicyAllowed || state.Binding != query.Binding || state.PeerSPKI != query.PeerSPKI || state.Key.ID != keyID || len(state.Key.Secret) < 32 {
				return time.Time{}, ErrForbidden
			}
			currentKey := sha256.Sum256(state.Key.Secret)
			if subtle.ConstantTimeCompare(currentKey[:], fingerprint[:]) != 1 {
				return time.Time{}, ErrForbidden
			}
			if len(state.SessionID) == 0 || len(state.SessionID) > 256 {
				return time.Time{}, ErrUnavailable
			}
			if sessionID != "" && state.SessionID != sessionID {
				return time.Time{}, ErrForbidden
			}
			now := time.Now()
			until := minTime(now.Add(5*time.Second), hard)
			for _, bound := range []time.Time{state.SessionExpiresAt, state.GrantExpiresAt, state.KeyExpiresAt, state.KeyHealthyUntil, state.ReplayReadyUntil} {
				if bound.IsZero() || !now.Before(bound) {
					return time.Time{}, ErrUnavailable
				}
				until = minTime(until, bound)
			}
			if user {
				bound, err := runtime.CheckUser(ctx, identity)
				if err != nil {
					return time.Time{}, err
				}
				if bound.IsZero() {
					return time.Time{}, ErrUnavailable
				}
				until = minTime(until, bound)
			}
			if ctx.Err() != nil || !time.Now().Before(until) {
				return time.Time{}, ErrUnavailable
			}
			if sessionID == "" {
				sessionID = state.SessionID
				hard = minTime(hard, minTime(state.KeyExpiresAt, minTime(state.SessionExpiresAt, state.GrantExpiresAt)))
			}
			return until, nil
		}
		fresh, err := check(ctx)
		if err != nil {
			return RenewalAuthority{}, err
		}
		return RenewalAuthority{ExpiresAt: hard, FreshUntil: fresh, Check: check}, nil
	}
	if err := validateHandler(config, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); err != nil {
		return HandlerConfig{}, err
	}
	return config, nil
}

func peerCertificateDeadlineSafe(peer *tls.ConnectionState, now time.Time) (time.Time, error) {
	if peer == nil || peer.Version < tls.VersionTLS13 || !peer.HandshakeComplete || len(peer.VerifiedChains) == 0 {
		return time.Time{}, ErrDelivery
	}
	return peerCertificateDeadline(peer, now)
}
