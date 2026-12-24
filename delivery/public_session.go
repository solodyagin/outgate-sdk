package delivery

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

// PublicSessionConfig enables renewable public delivery for exact, bodyless
// GET endpoints. Authenticate must verify the application's credentials and call
// BindUserSession before returning. CheckUser must verify the same authenticated
// identity against authoritative revocation state. Both honor cancellation
// and treat request data as read-only.
// Paths selects SSE endpoints. WebSocketPaths selects separate HTTP/1.1 Upgrade
// endpoints on a transport that supports http.Hijacker. Neither accepts CONNECT.
type PublicSessionConfig struct {
	Paths          []string
	WebSocketPaths []string
	Renewal        *SecurityRenewal
	Authenticate   func(*http.Request) error
	CheckUser      func(context.Context, delegation.Identity) (time.Time, error)
}

func (c *PublicSessionConfig) valid() bool {
	if c == nil {
		return true
	}
	count := len(c.Paths) + len(c.WebSocketPaths)
	if c.Renewal == nil || c.Renewal.options.MaxActive == 0 || c.Authenticate == nil || c.CheckUser == nil || count == 0 || count > 32 {
		return false
	}
	seen := make(map[string]bool, count)
	for _, paths := range [][]string{c.Paths, c.WebSocketPaths} {
		for _, path := range paths {
			prefix, err := v1.NormalizePrefix(path)
			if err != nil || prefix != path || seen[path] {
				return false
			}
			seen[path] = true
		}
	}
	return true
}

type publicSessionBindKey struct{}
type publicSessionKey struct{}

type publicSessionBind struct {
	mu       sync.Mutex
	identity delegation.Identity
	target   string
	called   bool
	invalid  bool
	closed   bool
}

// BindUserSession attaches an independently verified browser identity during
// PublicSessionConfig.Authenticate. A request permits one binding. Calling it
// without an eligible admission context, after authentication returns, or with
// the wrong target fails closed. It does not validate hostile token claims.
func BindUserSession(ctx context.Context, id delegation.Identity) error {
	if ctx == nil {
		return ErrDelivery
	}
	bind, _ := ctx.Value(publicSessionBindKey{}).(*publicSessionBind)
	if bind == nil {
		return ErrDelivery
	}
	bind.mu.Lock()
	defer bind.mu.Unlock()
	if bind.closed {
		return ErrDelivery
	}
	if bind.called || ctx.Err() != nil || id.Target != bind.target || !time.Now().Before(id.ExpiresAt) ||
		!validSessionText(id.Issuer, 2048) || !validSessionText(id.SessionID, 256) ||
		!validSessionText(id.TokenID, 256) || !validSessionText(id.Subject, 256) ||
		!validSessionText(id.KeyID, 256) || !validSessionText(id.Actor, 64) {
		bind.invalid = true
		return ErrDelivery
	}
	bind.called, bind.identity = true, id
	return nil
}

func validSessionText(value string, limit int) bool {
	return value != "" && len(value) <= limit && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

// PublicUserSession returns the identity of an admitted public SSE or WebSocket request.
// A public user session does not convey a signed caller or delegation assertion.
func PublicUserSession(ctx context.Context) (delegation.Identity, bool) {
	id, ok := ctx.Value(publicSessionKey{}).(delegation.Identity)
	return id, ok
}

func authenticateSession(c *PublicSessionConfig, req *http.Request, binding Binding) (id delegation.Identity, err error) {
	bind := &publicSessionBind{target: binding.Target}
	auth := req.Clone(context.WithValue(req.Context(), publicSessionBindKey{}, bind))
	auth.Body = http.NoBody
	defer func() {
		bind.mu.Lock()
		defer bind.mu.Unlock()
		bind.closed = true
		if recover() != nil {
			err = ErrUnavailable
		}
		if err == nil {
			if !bind.called || bind.invalid {
				err = ErrDelivery
			} else {
				id = bind.identity
			}
		}
	}()
	err = c.Authenticate(auth)
	return
}

func (c HandlerConfig) servePublicSession(w http.ResponseWriter, r *http.Request, next http.Handler,
	admission context.Context, native nativeDeadlines, hijacker http.Hijacker, meta httpsig.Request, binding Binding, slot *renewalReservation,
	start, until, hard time.Time, now func() time.Time,
) {
	cfg := c.Public.Session
	if r.Body != nil && r.Body != http.NoBody {
		// Native HTTP/3 can omit Content-Length even for a bodyless request.
		// Require EOF without buffering and enforce the admission deadline on I/O.
		stopRead := watchNativeExpiry(admission, native)
		var probe [1]byte
		_, err := io.ReadFull(r.Body, probe[:])
		stopRead()
		if err != io.EOF || admission.Err() != nil || len(r.Trailer) != 0 {
			reject(w, ErrForbidden)
			return
		}
	}
	if admission.Err() != nil || !now().Before(until) {
		reject(w, ErrUnavailable)
		return
	}
	id, err := authenticateSession(cfg, publicRequest(r, admission, binding), binding)
	if err != nil {
		reject(w, err)
		return
	}
	hard = minTime(minTime(hard, id.ExpiresAt), start.Add(15*time.Minute))
	checkUser := func(ctx context.Context) (lease time.Time, result error) {
		defer func() {
			if recover() != nil {
				lease, result = time.Time{}, ErrUnavailable
			}
		}()
		if ctx.Err() != nil {
			return time.Time{}, ErrUnavailable
		}
		userUntil, err := cfg.CheckUser(ctx, id)
		if err != nil {
			return time.Time{}, err
		}
		current := now()
		if ctx.Err() != nil || !current.Before(userUntil) || userUntil.After(current.Add(30*time.Second)) {
			return time.Time{}, ErrUnavailable
		}
		return userUntil, nil
	}
	userUntil, err := checkUser(admission)
	if err != nil {
		reject(w, err)
		return
	}
	until = minTime(minTime(until, userUntil), hard)
	if admission.Err() != nil || !now().Before(until) {
		reject(w, ErrUnavailable)
		return
	}
	if err := slot.bindPublicSession(id.Issuer, id.SessionID); err != nil {
		rejectPublicSessionCapacity(w, err)
		return
	}
	recheck := func(ctx context.Context) (time.Time, error) {
		currentBinding, transportUntil, err := authorizePublic(c.Public, ctx, r.TLS, meta)
		if err != nil || currentBinding != binding {
			return time.Time{}, ErrUnavailable
		}
		current := now()
		if !current.Before(transportUntil) || transportUntil.After(current.Add(5*time.Second)) {
			return time.Time{}, ErrUnavailable
		}
		userUntil, err := checkUser(ctx)
		if err != nil {
			return time.Time{}, err
		}
		return minTime(minTime(transportUntil, userUntil), hard), nil
	}
	exchange, stop := context.WithDeadline(r.Context(), hard)
	defer stop()
	ctx, cancel := context.WithCancelCause(exchange)
	defer cancel(nil)
	controller := startRenewal(ctx, slot, until, hard, cancel, recheck)
	defer controller.Close()
	if ctx.Err() != nil {
		reject(w, ErrUnavailable)
		return
	}
	ctx = context.WithValue(ctx, publicSessionKey{}, id)
	request := publicRequest(r, ctx, binding)
	// The transport owns the original body. Authentication and the application
	// receive only the bodyless request.
	request.Body = http.NoBody
	if hijacker != nil {
		servePublicWebSocket(w, request, next, native, hijacker, controller.Valid, cancel)
		return
	}
	stopNative := watchNativeExpiry(ctx, native)
	defer stopNative()
	next.ServeHTTP(w, request)
}

func (c *PublicSessionConfig) matches(path string) bool {
	return c != nil && (slices.Contains(c.Paths, path) || slices.Contains(c.WebSocketPaths, path))
}

func rejectPublicSessionCapacity(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrRateLimited) {
		w.Header().Set("Retry-After", "1")
	}
	reject(w, err)
}
