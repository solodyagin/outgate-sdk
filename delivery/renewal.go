package delivery

import (
	"context"
	"strings"
	"sync"
	"time"
)

// RenewalOptions bounds the owners and cooperative checks of a shared incoming
// delivery renewal pool. Zero intervals select one second; explicit intervals
// may only tighten that bound.
type RenewalOptions struct {
	MaxActive int
	// MaxPerPublicSession bounds public streams for one verified issuer and sid
	// within this pool. Zero selects 10. MaxActive still applies independently.
	MaxPerPublicSession int
	Interval, Timeout   time.Duration
}

// RenewalAuthority binds one exchange to trusted session/grant expiry and a
// cooperative current-state checker. ExpiresAt is mandatory and immutable.
// Check must verify the original peer/SPKI, grant, recipient session/registration,
// route/method policy and credential revocation freshness. Signed delivery also
// requires the exact HMAC ID AND bytes, replay readiness and, when present,
// user revocation freshness (including issuer/sid/jti).
// Capture those original values during BindRenewal or public HTTP admission.
// Never select a replacement route, key, user or session. Copy any mutable data
// retained by the closure.
// Check must not repeat rate admission, signature/replay commit or dispatch.
// Return a future freshness lease no later than now+5s and ExpiresAt; the handler
// enforces certificate/JWT bounds and parent cancellation independently.
// Errors fail closed.
// The runtime must keep all borrowed stores alive until Handler.Shutdown returns.
type RenewalAuthority struct {
	ExpiresAt time.Time
	// FreshUntil is required for ordinary public HTTP renewal. For signed
	// delivery it optionally tightens the initial Authorize lease. When set,
	// it must be future and no later than now+5s.
	FreshUntil time.Time
	Check      func(context.Context) (time.Time, error)
}

// SecurityRenewal reserves capacity for incoming exchange renewal. It must not
// be copied. Configure it explicitly for signed delivery, a public session or
// ordinary public HTTP with native expiry.
// It starts no goroutines, timers or queues.
type SecurityRenewal struct {
	mu             sync.Mutex
	options        RenewalOptions
	active         int
	publicSessions map[publicSessionID]int
}

type publicSessionID struct{ issuer, sid string }

// NewSecurityRenewal creates an explicitly bounded pool. Invalid options fail
// closed; MaxActive has no implicit default.
func NewSecurityRenewal(options RenewalOptions) (*SecurityRenewal, error) {
	if options.MaxPerPublicSession == 0 {
		options.MaxPerPublicSession = 10
	}
	if options.Interval == 0 {
		options.Interval = time.Second
	}
	if options.Timeout == 0 {
		options.Timeout = time.Second
	}
	if options.MaxActive < 1 || options.MaxActive > 1000000 ||
		options.MaxPerPublicSession < 1 || options.MaxPerPublicSession > 1000000 ||
		options.Interval <= 0 || options.Interval > time.Second ||
		options.Timeout <= 0 || options.Timeout > time.Second {
		return nil, ErrDelivery
	}
	return &SecurityRenewal{options: options, publicSessions: make(map[publicSessionID]int)}, nil
}

// Active returns only the number of owned reservations, without identities.
func (p *SecurityRenewal) Active() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active
}

// acquire is private: only the handler owns reservation lifecycle.
// A zero or missing pool cannot silently select unbounded admission.
func (p *SecurityRenewal) acquire() (*renewalReservation, error) {
	if p == nil {
		return nil, ErrDelivery
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.options.MaxActive == 0 {
		return nil, ErrDelivery
	}
	if p.active >= p.options.MaxActive {
		return nil, ErrRateLimited
	}
	p.active++
	return &renewalReservation{pool: p}, nil
}

type renewalReservation struct {
	pool          *SecurityRenewal
	once          sync.Once
	publicSession publicSessionID
}

// bindPublicSession is called once by the owning handler after authentication
// and the initial user check. The existing reservation bounds the map size.
func (r *renewalReservation) bindPublicSession(issuer, sid string) error {
	p := r.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	session := publicSessionID{issuer: issuer, sid: sid}
	if p.publicSessions[session] >= p.options.MaxPerPublicSession {
		return ErrRateLimited
	}
	// Avoid retaining larger authentication buffers through substring keys.
	r.publicSession = publicSessionID{issuer: strings.Clone(issuer), sid: strings.Clone(sid)}
	p.publicSessions[r.publicSession]++
	return nil
}

func (r *renewalReservation) release() {
	if r == nil {
		return
	}
	r.once.Do(func() {
		p := r.pool
		p.mu.Lock()
		defer p.mu.Unlock()
		p.active--
		if session := r.publicSession; session != (publicSessionID{}) {
			p.publicSessions[session]--
			if p.publicSessions[session] == 0 {
				delete(p.publicSessions, session)
			}
		}
	})
}
