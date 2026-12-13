package lease

import (
	"context"
	"sync"
	"time"
)

// Controller owns one sequential checker. Expiry never waits for the
// checker, but Close does: callers must retain backing stores until it returns.
// Callers retain their reservation until Close returns.
type Controller struct {
	mu       sync.Mutex
	until    time.Time
	terminal bool
	failure  error
	timer    *time.Timer
	cancel   context.CancelCauseFunc
	stop     context.CancelFunc
	done     chan struct{}
}

func Start(parent context.Context, interval, timeout time.Duration, failure error, initial, hard time.Time, cancel context.CancelCauseFunc, check func(context.Context) (time.Time, error)) *Controller {
	ctx, stop := context.WithCancel(parent)
	r := &Controller{failure: failure, until: initial, cancel: cancel, stop: stop, done: make(chan struct{})}
	r.timer = time.AfterFunc(time.Hour, r.expire)
	r.timer.Stop()
	valid := interval > 0 && timeout > 0 && failure != nil && check != nil && cancel != nil &&
		time.Now().Before(initial) && !initial.After(time.Now().Add(5*time.Second)) &&
		(hard.IsZero() || !initial.After(hard))
	if !valid {
		r.finish(failure)
		close(r.done)
		return r
	}
	r.timer.Reset(time.Until(initial))
	go func() {
		defer close(r.done)
		defer r.finish(nil)

		for ctx.Err() == nil {
			r.mu.Lock()
			until, terminal := r.until, r.terminal
			r.mu.Unlock()
			if terminal {
				return
			}
			pause := time.NewTimer(min(interval, max(time.Nanosecond, time.Until(until)/2)))
			select {
			case <-ctx.Done():
				pause.Stop()
				return
			case <-pause.C:
			}
			deadline := earliest(until, time.Now().Add(timeout))
			probe, end := context.WithDeadline(ctx, deadline)
			timedOut := make(chan struct{})
			disarm := context.AfterFunc(probe, func() { defer close(timedOut); r.finish(failure) })
			next, err := check(probe)
			if !disarm() {
				<-timedOut
			}
			failed := probe.Err() != nil || err != nil
			end()
			r.mu.Lock()
			now := time.Now()
			accepted := !failed && !r.terminal && ctx.Err() == nil && now.Before(deadline) &&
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
				r.finish(failure)
				return
			}
		}
	}()
	return r
}

func (r *Controller) expire() {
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
		r.cancel(r.failure)
	}
	r.stop()
}

func (r *Controller) finish(cause error) {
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

func (r *Controller) Close() {
	r.finish(nil)
	<-r.done
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (r *Controller) Done() <-chan struct{} { return r.done }

// Valid checks absolute expiry even if the timer has not yet run.
func (r *Controller) Valid() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.terminal && time.Now().Before(r.until)
}
