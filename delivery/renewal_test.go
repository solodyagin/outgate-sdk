package delivery

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestRenewalOptions(t *testing.T) {
	for _, options := range []RenewalOptions{
		{}, {MaxActive: -1}, {MaxActive: 1000001},
		{MaxActive: 1, MaxPerPublicSession: -1}, {MaxActive: 1, MaxPerPublicSession: 1000001},
		{MaxActive: 1, Interval: -1}, {MaxActive: 1, Timeout: -1},
		{MaxActive: 1, Interval: time.Second + 1},
		{MaxActive: 1, Timeout: time.Second + 1},
	} {
		if pool, err := NewSecurityRenewal(options); !errors.Is(err, ErrDelivery) || pool != nil {
			t.Fatalf("invalid options accepted: %+v", options)
		}
	}
	for _, options := range []RenewalOptions{
		{MaxActive: 1}, {MaxActive: 1000000},
		{MaxActive: 2, Interval: time.Nanosecond, Timeout: time.Nanosecond},
	} {
		pool, err := NewSecurityRenewal(options)
		if err != nil || pool.Active() != 0 {
			t.Fatalf("valid options rejected: %+v, %v", options, err)
		}
		if options.Interval == 0 && pool.options.Interval != time.Second ||
			options.Timeout == 0 && pool.options.Timeout != time.Second ||
			options.MaxPerPublicSession == 0 && pool.options.MaxPerPublicSession != 10 {
			t.Fatal("incorrect defaults")
		}
		options.MaxActive = 0
		if pool.options.MaxActive == 0 {
			t.Fatal("pool aliases caller options")
		}
	}
	for _, pool := range []*SecurityRenewal{nil, {}} {
		if slot, err := pool.acquire(); !errors.Is(err, ErrDelivery) || slot != nil || pool.Active() != 0 {
			t.Fatal("missing authority accepted")
		}
	}
}

func TestRenewalConcurrentAdmissionAndRelease(t *testing.T) {
	const capacity, contenders = 7, 64
	pool, err := NewSecurityRenewal(RenewalOptions{MaxActive: capacity})
	if err != nil {
		t.Fatal(err)
	}
	// All contenders finish admission while successful owners remain held.
	// This proves rejected admissions cannot queue or manufacture capacity.
	for range 10 {
		start := make(chan struct{})
		owners := make(chan *renewalReservation, contenders)
		var admissions sync.WaitGroup
		for range contenders {
			admissions.Go(func() {
				<-start
				owner, err := pool.acquire()
				if err == nil {
					owners <- owner
				} else if !errors.Is(err, ErrRateLimited) || owner != nil {
					t.Error("unexpected admission result", err)
				}
			})
		}
		close(start)
		admissions.Wait()
		close(owners)
		if len(owners) != capacity || pool.Active() != capacity {
			t.Fatalf("capacity violated: owners=%d active=%d", len(owners), pool.Active())
		}
		var releases sync.WaitGroup
		for owner := range owners {
			for range 8 {
				releases.Go(func() { owner.release() })
			}
		}
		releases.Wait()
		if pool.Active() != 0 {
			t.Fatal("release leaked or double-freed capacity", pool.Active())
		}
	}
	var empty *renewalReservation
	empty.release()
}
