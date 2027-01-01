package delivery

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

// PublicConfig explicitly enables ordinary external HTTP delivery alongside
// signed delivery. Authorize must verify the exact gateway transport identity,
// current recipient session/grant, public route policy and credential freshness.
// HTTP fields are untrusted hints. It must honor ctx and return the recipient
// tuple (Caller/GrantID empty) and a fresh lease of at most five seconds.
// Public delivery creates no signed caller identity and supplies no replay
// authority. Session optionally enables bounded user-session renewal for SSE
// and WebSocket. HTTPRenewal selects ordinary HTTP paths with renewable
// transport and route authorization.
type PublicConfig struct {
	Authorize   func(context.Context, *tls.ConnectionState, httpsig.Request) (Binding, time.Time, error)
	Session     *PublicSessionConfig
	HTTPRenewal *PublicHTTPRenewalConfig
}

// PublicHTTPRenewalConfig enables renewal for ordinary HTTP on exact decoded
// paths. These paths must be distinct from the SSE and WebSocket paths.
// Authorize replaces PublicConfig.Authorize on these paths and must perform the
// same checks while binding the original peer, recipient session/grant and route
// policy in one step. The returned authority must include FreshUntil as the
// initial authorization lease and Check must revalidate that same authority.
// Neither callback admits another request or creates caller or user identity.
// Both callbacks must honor cancellation and treat request metadata as read-only.
type PublicHTTPRenewalConfig struct {
	Paths     []string
	Renewal   *SecurityRenewal
	Authorize func(context.Context, *tls.ConnectionState, httpsig.Request) (Binding, RenewalAuthority, error)
}

func (c *PublicHTTPRenewalConfig) valid(session *PublicSessionConfig) bool {
	if c == nil {
		return true
	}
	if c.Authorize == nil || c.Renewal == nil || c.Renewal.options.MaxActive == 0 || len(c.Paths) == 0 || len(c.Paths) > 32 {
		return false
	}
	seen := make(map[string]bool, len(c.Paths))
	for _, path := range c.Paths {
		prefix, err := v1.NormalizePrefix(path)
		if err != nil || prefix != path || seen[path] || session.matches(path) {
			return false
		}
		seen[path] = true
	}
	return true
}

type publicContextKey struct{}
type publicContext struct {
	binding Binding
	mount   MountInfo
}

// PublicFromContext returns explicitly authorized external delivery coordinates.
// These are not a signed caller, user assertion or application authentication.
func PublicFromContext(ctx context.Context) (Binding, MountInfo, bool) {
	value, ok := ctx.Value(publicContextKey{}).(publicContext)
	return value.binding, value.mount, ok
}

// Any partial security envelope stays on the strict signed path, including
// empty fields and noncanonical casing in programmatically built HTTP headers.
func (c HandlerConfig) signedAttempt(r *http.Request) bool {
	for name := range r.Header {
		lower := strings.ToLower(name)
		if lower == "signature" || lower == "signature-input" || strings.HasPrefix(lower, "x-outgate-") || strings.HasPrefix(lower, "x-user-") {
			return true
		}
		for _, attribute := range c.Verifier.attributes {
			if lower == attribute {
				return true
			}
		}
	}
	return false
}

func authorizePublic(config *PublicConfig, ctx context.Context, peer *tls.ConnectionState, meta httpsig.Request) (binding Binding, until time.Time, err error) {
	defer func() {
		if recover() != nil {
			binding = Binding{}
			until = time.Time{}
			err = ErrUnavailable
		}
	}()
	return config.Authorize(ctx, peer, meta)
}

func authorizePublicHTTP(config *PublicHTTPRenewalConfig, ctx context.Context, peer *tls.ConnectionState, meta httpsig.Request) (binding Binding, authority RenewalAuthority, err error) {
	defer func() {
		if recover() != nil {
			err = ErrUnavailable
		}
	}()
	return config.Authorize(ctx, peer, meta)
}

func checkPublicHTTP(ctx context.Context, check func(context.Context) (time.Time, error)) (until time.Time, err error) {
	defer func() {
		if recover() != nil {
			err = ErrUnavailable
		}
	}()
	return check(ctx)
}

func (c HandlerConfig) servePublic(w http.ResponseWriter, r *http.Request, next http.Handler, now func() time.Time) {
	if r.TLS == nil || r.TLS.Version < tls.VersionTLS13 || !r.TLS.HandshakeComplete || len(r.TLS.VerifiedChains) == 0 {
		reject(w, ErrDelivery)
		return
	}
	hard, err := peerCertificateDeadline(r.TLS, now())
	if err != nil {
		reject(w, err)
		return
	}
	path, err := v1.DecodeRoutePath(r.RequestURI)
	if err != nil {
		reject(w, ErrDelivery)
		return
	}
	websocket := c.Public.Session != nil && slices.Contains(c.Public.Session.WebSocketPaths, path)
	meta, err := requestMetadata(r, websocket)
	if err != nil {
		reject(w, err)
		return
	}
	if len(r.Trailer) != 0 || len(r.Header.Values("Trailer")) != 0 {
		reject(w, ErrForbidden)
		return
	}
	var hijacker http.Hijacker
	if websocket {
		if r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || !v1.IsWebSocketUpgrade(meta.Headers) {
			reject(w, ErrForbidden)
			return
		}
		hijacker = responseHijacker(w)
		if hijacker == nil {
			reject(w, ErrUnavailable)
			return
		}
	}
	session := c.Public.Session.matches(path)
	renewal := c.Public.HTTPRenewal
	var pool *SecurityRenewal
	if session {
		if r.Method != http.MethodGet || r.ContentLength > 0 || len(r.TransferEncoding) != 0 {
			reject(w, ErrForbidden)
			return
		}
		pool = c.Public.Session.Renewal
	} else if renewal != nil && slices.Contains(renewal.Paths, path) {
		pool = renewal.Renewal
	}
	var slot *renewalReservation
	if pool != nil {
		slot, err = pool.acquire()
		if err != nil {
			rejectPublicCapacity(w, err)
			return
		}
		defer slot.release()
	}
	native, ok := deadlineWriter(w)
	if r.ProtoMajor > 2 {
		_, reset := native.(interface{ AbortStream() })
		ok = ok && reset
	}
	if !ok {
		reject(w, ErrUnavailable)
		return
	}
	start := now()
	parent := context.WithValue(r.Context(), publicSessionKey{}, struct{}{})
	admission, stop := context.WithDeadline(parent, minTime(start.Add(5*time.Second), hard))
	defer stop()
	var binding Binding
	var until time.Time
	var authority RenewalAuthority
	if slot != nil && !session {
		binding, authority, err = authorizePublicHTTP(renewal, admission, r.TLS, meta)
		until = authority.FreshUntil
	} else {
		binding, until, err = authorizePublic(c.Public, admission, r.TLS, meta)
	}
	if err != nil {
		reject(w, err)
		return
	}
	prefix, prefixErr := v1.NormalizePrefix(binding.Prefix)
	if prefixErr != nil || prefix != binding.Prefix || !v1.MatchesPrefix(prefix, path) || binding.Target == "" || binding.Instance == "" || binding.Version == "" || binding.Caller != "" || binding.GrantID != "" {
		reject(w, ErrForbidden)
		return
	}
	if admission.Err() != nil || !now().Before(until) || until.After(start.Add(5*time.Second)) {
		reject(w, ErrUnavailable)
		return
	}
	until = minTime(until, hard)
	if session {
		c.servePublicSession(w, r, next, admission, native, hijacker, meta, binding, slot, start, until, hard, now)
		return
	}
	var ctx context.Context
	if slot != nil {
		hard = minTime(hard, authority.ExpiresAt)
		until = minTime(until, hard)
		if authority.Check == nil || !now().Before(until) {
			reject(w, ErrUnavailable)
			return
		}
		exchange, end := context.WithDeadline(parent, hard)
		defer end()
		var cancel context.CancelCauseFunc
		ctx, cancel = context.WithCancelCause(exchange)
		defer cancel(nil)
		controller := startRenewal(ctx, slot, until, hard, cancel, func(ctx context.Context) (time.Time, error) {
			// Check returns a fresh lease for the original authority. The SDK
			// enforces the peer certificate bound independently of the callback.
			until, err := checkPublicHTTP(ctx, authority.Check)
			if err == nil && (until.After(authority.ExpiresAt) || until.After(now().Add(5*time.Second))) {
				return time.Time{}, ErrUnavailable
			}
			return minTime(until, hard), err
		})
		defer controller.Close()
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(admission, until)
		defer cancel()
	}
	stopNative := watchNativeExpiry(ctx, native)
	defer stopNative()
	request := publicRequest(r, ctx, binding)
	if request.Body != nil && request.Body != http.NoBody {
		body := ownBody(request.Body)
		request.Body = body
		defer body.finish()
	}
	if ctx.Err() != nil {
		reject(w, ErrUnavailable)
		return
	}
	next.ServeHTTP(w, request)
}

func publicRequest(r *http.Request, ctx context.Context, binding Binding) *http.Request {
	// External traffic must never inherit an authenticated delivery context.
	ctx = context.WithValue(ctx, deliveryContextKey{}, struct{}{})
	ctx = context.WithValue(ctx, publicSessionBindKey{}, struct{}{})
	ctx = context.WithValue(ctx, publicContextKey{}, publicContext{binding, MountInfo{Prefix: binding.Prefix, OriginalRequestURI: r.RequestURI}})
	request := r.Clone(ctx)
	request.Header.Set("X-Forwarded-Prefix", binding.Prefix)
	for name := range request.Header {
		if strings.HasPrefix(strings.ToLower(name), "x-tunnel-") {
			delete(request.Header, name)
		}
	}
	return request
}

func rejectPublicCapacity(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrRateLimited) {
		w.Header().Set("Retry-After", "1")
	}
	reject(w, err)
}
