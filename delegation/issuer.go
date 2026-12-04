package delegation

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

var ErrIssuerStarted = errors.New("outgate: issuer refresh loop already started")

// IssuerConfig binds one exact issuer/claim profile to one deployment-controlled
// JWKS URL/CA. No token claim selects another issuer, URL or algorithm. Interval
// defaults to one minute; 30s..2m is supported and it must be shorter than TTL.
type IssuerConfig struct {
	Issuer    string
	Claims    ClaimMap
	ClockSkew time.Duration
	JWKS      JWKSConfig
	Interval  time.Duration
}

// Issuer exclusively owns its verifier's keys and a shared JWKS refresh budget.
// Construction performs no I/O/workers. Refresh or Run must initially succeed
// before verification/Health can allow anything. Verifier is borrowed; keep the
// Issuer alive, and Shutdown invalidates that verifier before joining active I/O.
type Issuer struct {
	verifier                 *Verifier
	loader                   *JWKSLoader
	interval                 time.Duration
	mu                       sync.Mutex
	active, started, closing bool
	changed, stop            chan struct{}
}

func NewIssuer(c IssuerConfig) (*Issuer, error) {
	if c.Interval == 0 {
		c.Interval = time.Minute
	}
	ttl := c.JWKS.TTL
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	if c.Interval < 30*time.Second || c.Interval > 2*time.Minute || c.Interval >= ttl {
		return nil, ErrConfig
	}
	v, err := newVerifierProfile(Config{Issuer: c.Issuer, Claims: c.Claims, ClockSkew: c.ClockSkew})
	if err != nil {
		return nil, err
	}
	loader, err := NewJWKSLoader(c.JWKS)
	if err != nil {
		return nil, err
	}
	v.controlled = true
	return &Issuer{verifier: v, loader: loader, interval: c.Interval, changed: make(chan struct{}), stop: make(chan struct{})}, nil
}

// Verifier returns a local-only verifier for APIs accepting *Verifier. External
// ReplaceKeys is rejected. Its Verify never performs network I/O; use Issuer.Verify
// only where an explicit bounded unknown-kid refresh is intended.
func (i *Issuer) Verifier() *Verifier { return i.verifier }

// Health reports only issuer-key availability, not user/credential revocation,
// policy, grants or replay readiness. It never renews keys or fetches a source.
func (i *Issuer) Health(ctx context.Context) (time.Time, error) {
	if i == nil || ctx == nil {
		return time.Time{}, ErrConfig
	}
	if err := issuerContextError(ctx); err != nil {
		return time.Time{}, err
	}
	v := i.verifier
	v.mu.RLock()
	defer v.mu.RUnlock()
	now := time.Now()
	if v.closed || len(v.keys.Keys) == 0 || now.Before(v.keys.LoadedAt) || !now.Before(v.keys.ValidUntil) {
		return time.Time{}, ErrJWKSUnavailable
	}
	return v.keys.ValidUntil, nil
}

// Refresh publishes only a successful whole source snapshot. Concurrent manual,
// scheduled and unknown-kid calls share one nonqueued owner and >=30s loader gate.
func (i *Issuer) Refresh(ctx context.Context) error {
	if i == nil || ctx == nil {
		return ErrConfig
	}
	i.mu.Lock()
	if i.closing {
		i.mu.Unlock()
		return ErrJWKSClosed
	}
	if i.active {
		i.mu.Unlock()
		return ErrJWKSRateLimited
	}
	if err := issuerContextError(ctx); err != nil {
		i.mu.Unlock()
		return err
	}
	i.active = true
	i.mu.Unlock()
	attempt, cancel := context.WithTimeout(ctx, i.loader.timeout)
	defer cancel()
	snapshot, err := i.loader.Load(attempt)
	i.mu.Lock()
	if err == nil {
		deadline, _ := attempt.Deadline()
		if i.closing || attempt.Err() != nil || !time.Now().Before(deadline) || !time.Now().Before(snapshot.ValidUntil) {
			err = ErrJWKSUnavailable
		} else {
			if publishErr := i.verifier.replaceKeys(snapshot, true, deadline); publishErr != nil {
				err = ErrJWKSUnavailable
			}
		}
	}
	i.active = false
	close(i.changed)
	i.changed = make(chan struct{})
	i.mu.Unlock()
	return err
}

// Verify opts into controlled unknown-kid refresh. A known invalid/expired key,
// malformed/foreign issuer token or initial unready state never triggers I/O.
// Caller/target remain trusted routing coordinates; successful refresh does not
// skip any JWT signature/claim checks or retry a dispatched business request.
func (i *Issuer) Verify(ctx context.Context, token, caller, target string) (Verified, error) {
	if i == nil || ctx == nil {
		return Verified{}, ErrConfig
	}
	if err := issuerContextError(ctx); err != nil {
		return Verified{}, err
	}
	verified, err := i.verifier.Verify(token, caller, target, time.Now())
	if err == nil {
		if err := issuerContextError(ctx); err != nil {
			return Verified{}, err
		}
		return verified, nil
	}
	if !i.unknownKey(token, caller, target) {
		return Verified{}, ErrAssertion
	}
	if err := i.Refresh(ctx); err != nil {
		return Verified{}, err
	}
	if err := issuerContextError(ctx); err != nil {
		return Verified{}, err
	}
	verified, err = i.verifier.Verify(token, caller, target, time.Now())
	if contextErr := issuerContextError(ctx); contextErr != nil {
		return Verified{}, contextErr
	}
	return verified, err
}

func (i *Issuer) unknownKey(token, caller, target string) bool {
	if len(token) > MaxTokenBytes || !serviceID(caller) || !serviceID(target) {
		return false
	}
	head, rest, ok := strings.Cut(token, ".")
	if !ok {
		return false
	}
	payload, signature, ok := strings.Cut(rest, ".")
	if !ok || strings.Contains(signature, ".") {
		return false
	}
	hb, err := decodePart(head, 1024)
	if err != nil {
		return false
	}
	header, err := object(hb)
	if err != nil {
		return false
	}
	alg, err := field(header, "alg", 16)
	if err != nil || alg != "RS256" {
		return false
	}
	typ, err := field(header, "typ", 64)
	if err != nil || typ != "outgate-delegation+jwt" {
		return false
	}
	kid, err := field(header, "kid", 128)
	if err != nil {
		return false
	}
	for _, unsupported := range []string{"crit", "b64"} {
		if _, present := header[unsupported]; present {
			return false
		}
	}
	if _, err := decodePart(signature, 1024); err != nil {
		return false
	}
	raw, err := decodePart(payload, 10752)
	if err != nil {
		return false
	}
	claims, err := object(raw)
	if err != nil {
		return false
	}
	issuer, err := field(claims, "iss", 2048)
	if err != nil || issuer != i.verifier.issuer {
		return false
	}
	var audience string
	if json.Unmarshal(claims["aud"], &audience) != nil {
		var audiences []string
		if json.Unmarshal(claims["aud"], &audiences) != nil || len(audiences) != 1 {
			return false
		}
		audience = audiences[0]
	}
	if audience != target {
		return false
	}
	var actor map[string]json.RawMessage
	if json.Unmarshal(claims["act"], &actor) != nil {
		return false
	}
	actual, err := field(actor, "sub", 128)
	if err != nil || actual != caller {
		return false
	}
	v := i.verifier
	v.mu.RLock()
	defer v.mu.RUnlock()
	// Initial bootstrap and expired snapshots are handled by trusted Refresh/Run,
	// never opportunistically opened by an unauthenticated business request.
	now := time.Now()
	return !v.closed && len(v.keys.Keys) > 0 && !now.Before(v.keys.LoadedAt) && now.Before(v.keys.ValidUntil) && v.keys.Keys[kid] == nil
}

// Run starts one refresh loop. Initial failure is returned before readiness;
// periodic failures retain the original valid cache and never extend its expiry.
// On cancellation/exit Run shuts down this owner and joins actual Load cleanup.
func (i *Issuer) Run(ctx context.Context) error {
	if i == nil || ctx == nil {
		return ErrConfig
	}
	i.mu.Lock()
	if i.closing {
		i.mu.Unlock()
		return ErrJWKSClosed
	}
	if i.started {
		i.mu.Unlock()
		return ErrIssuerStarted
	}
	i.started = true
	i.mu.Unlock()
	// One cancellation notification fences cached keys even when a synchronous
	// fetch is still blocked in actual Body.Close. It never replaces that owner.
	notified := make(chan struct{})
	stopNotification := context.AfterFunc(ctx, func() { defer close(notified); i.beginShutdown() })
	defer func() {
		if !stopNotification() {
			<-notified
		}
		_ = i.Shutdown(context.Background())
	}()
	if _, err := i.Health(ctx); err != nil {
		if err := i.Refresh(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
	timer := time.NewTicker(i.interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-i.stop:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return nil
		case <-timer.C:
			if err := i.Refresh(ctx); errors.Is(err, ErrJWKSClosed) {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return nil
			}
		}
	}
}

// Shutdown fences the borrowed verifier immediately, cancels the shared source,
// and waits actual refresh publication/Read/Close cleanup. Timeout retains that
// owner; repeated Shutdown is safe. Run observes stop and returns independently.
func (i *Issuer) Shutdown(ctx context.Context) error {
	if i == nil {
		return nil
	}
	if ctx == nil {
		return ErrConfig
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	i.beginShutdown()
	if err := i.loader.Shutdown(ctx); err != nil {
		return err
	}
	i.mu.Lock()
	for i.active {
		changed := i.changed
		i.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
		i.mu.Lock()
	}
	i.mu.Unlock()
	return nil
}

func issuerContextError(ctx context.Context) error {
	if ctx.Err() != nil {
		return errors.Join(ErrJWKSUnavailable, ctx.Err())
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return errors.Join(ErrJWKSUnavailable, context.DeadlineExceeded)
	}
	return nil
}

func (i *Issuer) beginShutdown() {
	i.mu.Lock()
	if !i.closing {
		i.closing = true
		close(i.stop)
		v := i.verifier
		v.mu.Lock()
		v.closed = true
		v.keys = KeySnapshot{}
		v.mu.Unlock()
	}
	i.mu.Unlock()
	l := i.loader
	l.mu.Lock()
	l.closing = true
	if l.cancel != nil {
		l.cancel()
	}
	l.mu.Unlock()
}
