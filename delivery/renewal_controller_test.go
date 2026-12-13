package delivery

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func waitRenewal(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("renewal failed to terminate")
	}
}

func TestRenewalControllerBlockedProbeRetainsOwner(t *testing.T) {
	for _, timeout := range []time.Duration{20 * time.Millisecond, time.Second} {
		pool, _ := NewSecurityRenewal(RenewalOptions{MaxActive: 1, Interval: time.Millisecond, Timeout: timeout})
		slot, _ := pool.acquire()
		ctx, cancel := context.WithCancelCause(context.Background())
		entered, release := make(chan struct{}), make(chan struct{})
		var calls atomic.Int32
		r := startRenewal(ctx, slot, time.Now().Add(100*time.Millisecond), time.Time{}, cancel, func(context.Context) (time.Time, error) {
			calls.Add(1)
			close(entered)
			<-release
			return time.Now().Add(time.Second), nil
		})
		waitRenewal(t, entered)
		waitRenewal(t, ctx.Done())
		if context.Cause(ctx) != ErrUnavailable {
			t.Fatal(context.Cause(ctx))
		}
		closed := make(chan struct{})
		go func() { r.Close(); slot.release(); close(closed) }()
		select {
		case <-closed:
			t.Fatal("checker ownership lost")
		default:
		}
		if pool.Active() != 1 || calls.Load() != 1 {
			t.Fatal("owner or sequential checker lost")
		}
		close(release)
		waitRenewal(t, closed)
		if pool.Active() != 0 {
			t.Fatal("owner leaked")
		}
	}
}

func TestRenewalControllerRejectsInvalidReplacement(t *testing.T) {
	for _, mode := range []string{"zero", "past", "overlong", "hard", "error"} {
		t.Run(mode, func(t *testing.T) {
			pool, _ := NewSecurityRenewal(RenewalOptions{MaxActive: 1, Interval: time.Millisecond})
			slot, _ := pool.acquire()
			defer slot.release()
			ctx, cancel := context.WithCancelCause(context.Background())
			hard := time.Now().Add(time.Second)
			r := startRenewal(ctx, slot, time.Now().Add(500*time.Millisecond), hard, cancel, func(context.Context) (time.Time, error) {
				switch mode {
				case "past":
					return time.Now().Add(-time.Second), nil
				case "overlong":
					return time.Now().Add(6 * time.Second), nil
				case "hard":
					return hard.Add(time.Second), nil
				case "error":
					return time.Now().Add(time.Second), ErrForbidden
				}
				return time.Time{}, nil
			})
			defer r.Close()
			waitRenewal(t, ctx.Done())
			if context.Cause(ctx) != ErrUnavailable {
				t.Fatal(context.Cause(ctx))
			}
		})
	}
}

func TestRenewalControllerExtendsAndStops(t *testing.T) {
	pool, _ := NewSecurityRenewal(RenewalOptions{MaxActive: 1, Interval: time.Millisecond})
	slot, _ := pool.acquire()
	defer slot.release()
	ctx, cancel := context.WithCancelCause(context.Background())
	initial := time.Now().Add(100 * time.Millisecond)
	updated := make(chan struct{})
	var calls atomic.Int32
	r := startRenewal(ctx, slot, initial, time.Time{}, cancel, func(context.Context) (time.Time, error) {
		if calls.Add(1) == 1 {
			close(updated)
		}
		return time.Now().Add(time.Second), nil
	})
	defer r.Close()
	waitRenewal(t, updated)
	timer := time.NewTimer(time.Until(initial.Add(30 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("renewed lease expired at old deadline")
	case <-timer.C:
	}
	cancel(context.Canceled)
	waitRenewal(t, r.Done())
}

func TestRenewalControllerRejectsInvalidInitialAuthority(t *testing.T) {
	pool, _ := NewSecurityRenewal(RenewalOptions{MaxActive: 1})
	slot, _ := pool.acquire()
	defer slot.release()
	for _, mode := range []string{"expired", "overlong", "hard", "missing-slot", "missing-check"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(context.Background())
			initial, hard := time.Now().Add(time.Second), time.Time{}
			owner := slot
			check := func(context.Context) (time.Time, error) {
				t.Error("invalid authority dispatched checker")
				return time.Time{}, nil
			}
			switch mode {
			case "expired":
				initial = time.Now().Add(-time.Second)
			case "overlong":
				initial = time.Now().Add(6 * time.Second)
			case "hard":
				hard = time.Now().Add(time.Millisecond)
			case "missing-slot":
				owner = nil
			case "missing-check":
				check = nil
			}
			r := startRenewal(ctx, owner, initial, hard, cancel, check)
			defer r.Close()
			waitRenewal(t, ctx.Done())
		})
	}
}
