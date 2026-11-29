package delivery

import (
	"sync"
	"time"
)

// RenewalOptions bounds the owners and cooperative checks of a shared incoming
// delivery renewal pool. Zero intervals select one second; explicit intervals
// may only tighten that bound.
type RenewalOptions struct {
	MaxActive         int
	Interval, Timeout time.Duration
}

// SecurityRenewal reserves capacity for incoming exchange renewal. It must not
// be copied. This primitive does not enable renewal in HandlerConfig: handler
// cancellation and cleanup ownership must be connected before it can be used.
// It starts no goroutines, timers or queues.
type SecurityRenewal struct {
	mu      sync.Mutex
	options RenewalOptions
	active  int
}

// NewSecurityRenewal creates an explicitly bounded pool. Invalid options fail
// closed; MaxActive has no implicit default.
func NewSecurityRenewal(options RenewalOptions) (*SecurityRenewal, error) {
	if options.Interval == 0 {
		options.Interval = time.Second
	}
	if options.Timeout == 0 {
		options.Timeout = time.Second
	}
	if options.MaxActive < 1 || options.MaxActive > 1000000 ||
		options.Interval <= 0 || options.Interval > time.Second ||
		options.Timeout <= 0 || options.Timeout > time.Second {
		return nil, ErrDelivery
	}
	return &SecurityRenewal{options: options}, nil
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

// acquire is deliberately private until the handler owns renewal lifecycle.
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
	pool *SecurityRenewal
	once sync.Once
}

func (r *renewalReservation) release() {
	if r == nil {
		return
	}
	r.once.Do(func() {
		r.pool.mu.Lock()
		r.pool.active--
		r.pool.mu.Unlock()
	})
}
