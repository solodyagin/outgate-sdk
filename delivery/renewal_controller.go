package delivery

import (
	"context"
	"time"

	"github.com/solodyagin/outgate-sdk/internal/lease"
)

func startRenewal(parent context.Context, slot *renewalReservation, initial, hard time.Time, cancel context.CancelCauseFunc, check func(context.Context) (time.Time, error)) *lease.Controller {
	var interval, timeout time.Duration
	if slot != nil && slot.pool != nil {
		interval, timeout = slot.pool.options.Interval, slot.pool.options.Timeout
	}
	return lease.Start(parent, interval, timeout, ErrUnavailable, initial, hard, cancel, check)
}
