package client

import (
	"errors"
	"time"

	"github.com/solodyagin/outgate-sdk/sessionstate"
)

// BeginSecurityRenewal captures the current transport BEFORE an independent
// security check. Invoke the returned function once with the verified result
// and a fresh absolute deadline at most five seconds away. A superseded check
// or one begun without an attached session returns ErrClientNotReady. Never
// retry its result on a replacement transport. Call Revoke on authority failure.
// SetSecurity remains a separate hard bound and invalidates outstanding checks.
// During graceful close the same transport may renew until its drain deadline.
func (c *Client) BeginSecurityRenewal() func(bool, time.Time) error {
	c.mu.Lock()
	c.securitySequence++
	seq, service := c.securitySequence, c.service
	c.mu.Unlock()
	return func(ready bool, until time.Time) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.finished || c.revoked || c.closing && (c.service == nil || !time.Now().Before(c.deadline)) {
			return ErrClientClosed
		}
		if service == nil || service != c.service || seq != c.securitySequence {
			return ErrClientNotReady
		}
		c.securitySequence++
		err := service.RenewSecurity(ready, until)
		if c.closing && errors.Is(err, sessionstate.ErrState) {
			return ErrClientClosed
		}
		if c.http != nil {
			c.http.renewSecurity(c.renewal.httpEpoch, ready && err == nil, until)
		}
		c.statusLocked()
		c.notifyLocked()
		return err
	}
}

// Requests keep their original hard/identity/replay bounds. A new transport
// cannot renew an earlier generation, even when it uses the same certificate.
func (s *serviceHTTPState) renewSecurity(epoch uint64, ready bool, until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for call := range s.active {
		if call.epoch != epoch {
			continue
		}
		if !ready {
			call.cancel()
			continue
		}
		call.renewLocked(until)
	}
}

func (call *serviceHTTPCall) renewLocked(until time.Time) {
	now := time.Now()
	if !now.Before(until) || !call.freshness.IsZero() && !now.Before(call.freshness) {
		call.cancel()
		return
	}
	call.freshness = until
	if call.freshnessTimer == nil {
		call.freshnessTimer = time.AfterFunc(time.Until(until), call.expireFreshness)
	} else {
		call.freshnessTimer.Reset(time.Until(until))
	}
}

func (call *serviceHTTPCall) expireFreshness() {
	s := call.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.active[call]; !ok {
		return
	}
	// A timer callback can already be queued when renewal wins the lock.
	if !time.Now().Before(call.freshness) {
		call.cancel()
	}
}

// Check absolute time before dispatch even if a timer is still queued.
func (call *serviceHTTPCall) live() bool {
	call.owner.mu.Lock()
	until := earlierDeadline(call.deadline, call.freshness)
	call.owner.mu.Unlock()
	return call.ctx.Err() == nil && (until.IsZero() || time.Now().Before(until)) && (call.local.controller == nil || call.local.controller.Valid())
}
