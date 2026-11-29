package delivery

import (
	"context"
	"sync"
	"time"
)

// renewalController owns one sequential checker. Expiry never waits for the
// checker, but close does: callers must retain backing stores until it returns.
// This is internal until native transport cancellation and handler ownership
// are wired together; cancel must abort the affected exchange, not its siblings.
type renewalController struct {
	mu       sync.Mutex
	until    time.Time
	terminal bool
	timer    *time.Timer
	cancel   context.CancelCauseFunc
	stop     context.CancelFunc
	done     chan struct{}
}

func startRenewal(parent context.Context, slot *renewalReservation, initial, hard time.Time, cancel context.CancelCauseFunc, check func(context.Context) (time.Time, error)) *renewalController {
	ctx, stop := context.WithCancel(parent)
	r := &renewalController{until: initial, cancel: cancel, stop: stop, done: make(chan struct{})}
	r.timer = time.AfterFunc(time.Hour, r.expire)
	r.timer.Stop()
	valid := slot != nil && slot.pool != nil && check != nil && cancel != nil &&
		time.Now().Before(initial) && !initial.After(time.Now().Add(5*time.Second)) &&
		(hard.IsZero() || !initial.After(hard))
	if !valid {
		r.finish(ErrUnavailable)
		close(r.done)
		return r
	}
	r.timer.Reset(time.Until(initial))
	go func() {
		defer close(r.done)
		defer r.finish(nil)
		options := slot.pool.options
		for ctx.Err() == nil {
			r.mu.Lock()
			until, terminal := r.until, r.terminal
			r.mu.Unlock()
			if terminal {
				return
			}
			pause := time.NewTimer(min(options.Interval, max(time.Nanosecond, time.Until(until)/2)))
			select {
			case <-ctx.Done():
				pause.Stop()
				return
			case <-pause.C:
			}
			probe, end := context.WithDeadline(ctx, minTime(until, time.Now().Add(options.Timeout)))
			timedOut := make(chan struct{})
			disarm := context.AfterFunc(probe, func() { defer close(timedOut); r.finish(ErrUnavailable) })
			next, err := check(probe)
			if !disarm() {
				<-timedOut
			}
			failed := probe.Err() != nil || err != nil
			end()
			r.mu.Lock()
			now := time.Now()
			accepted := !failed && !r.terminal && ctx.Err() == nil && now.Before(r.until) &&
				now.Before(next) && !next.After(now.Add(5*time.Second)) && (hard.IsZero() || !next.After(hard))
			if accepted {
				r.until = next
				// Timer callbacks are serialized by mu. A callback already running
				// must recheck the updated deadline before expiring the exchange.
				r.timer.Stop()
				r.timer.Reset(time.Until(next))
			}
			r.mu.Unlock()
			if !accepted {
				r.finish(ErrUnavailable)
				return
			}
		}
	}()
	return r
}

func (r *renewalController) expire() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.terminal {
		return
	}
	if left := time.Until(r.until); left > 0 {
		r.timer.Reset(left)
		return
	}
	r.terminal = true
	if r.cancel != nil {
		r.cancel(ErrUnavailable)
	}
	r.stop()
}

func (r *renewalController) finish(cause error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.terminal {
		return
	}
	r.terminal = true
	r.timer.Stop()
	if r.cancel != nil {
		r.cancel(cause)
	}
	r.stop()
}

func (r *renewalController) close() {
	r.finish(nil)
	<-r.done
}
