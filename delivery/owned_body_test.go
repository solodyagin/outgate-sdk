package delivery

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/httpsig"
)

type blockedBody struct {
	readEntered, readRelease, closeEntered, closeRelease chan struct{}
	closes                                               atomic.Int32
}

func (b *blockedBody) Read([]byte) (int, error) {
	close(b.readEntered)
	<-b.readRelease
	return 0, io.EOF
}
func (b *blockedBody) Close() error {
	b.closes.Add(1)
	close(b.closeEntered)
	<-b.closeRelease
	return io.ErrUnexpectedEOF
}

func TestOwnedBodyCloseJoinsAndReadRetainsOwner(t *testing.T) {
	raw := &blockedBody{make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{}), atomic.Int32{}}
	var readOnce, closeOnce sync.Once
	defer readOnce.Do(func() { close(raw.readRelease) })
	defer closeOnce.Do(func() { close(raw.closeRelease) })
	b := ownBody(raw)
	readDone := make(chan struct{})
	go func() { defer close(readDone); _, _ = b.Read(make([]byte, 1)) }()
	waitRenewal(t, raw.readEntered)
	results := make(chan error, 8)
	for range 8 {
		go func() { results <- b.Close() }()
	}
	waitRenewal(t, raw.closeEntered)
	select {
	case <-results:
		t.Fatal("Close returned before actual Close")
	default:
	}
	if _, err := b.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatal("read admitted after Close", err)
	}
	closeOnce.Do(func() { close(raw.closeRelease) })
	for range 8 {
		select {
		case err := <-results:
			if err != io.ErrUnexpectedEOF {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("Close waiter stuck")
		}
	}
	finished := make(chan struct{})
	go func() { b.finish(); close(finished) }()
	select {
	case <-finished:
		t.Fatal("Close lost live Read")
	default:
	}
	readOnce.Do(func() { close(raw.readRelease) })
	waitRenewal(t, readDone)
	waitRenewal(t, finished)
	if raw.closes.Load() != 1 {
		t.Fatal("duplicate underlying Close")
	}
}

func TestHandlerShutdownWaitsForBodyCleanup(t *testing.T) {
	for _, stage := range []string{"read", "close"} {
		t.Run(stage, func(t *testing.T) {
			f := setupAt(t, httpsig.Gateway, false, time.Now())
			raw := &blockedBody{make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{}), atomic.Int32{}}
			var readOnce, closeOnce sync.Once
			defer readOnce.Do(func() { close(raw.readRelease) })
			defer closeOnce.Do(func() { close(raw.closeRelease) })
			if stage == "read" {
				closeOnce.Do(func() { close(raw.closeRelease) })
			}
			cfg := HandlerConfig{Verifier: f.verifier, ReplayNamespace: "instance-1",
				Prepare: func(context.Context, *tls.ConnectionState, httpsig.Request) (Key, Binding, error) {
					return f.key, f.binding, nil
				},
				Authorize: func(context.Context, httpsig.Request, Verified) (time.Time, error) {
					return time.Now().Add(time.Second), nil
				},
				ReplayStore: replayFunc(func(context.Context, httpsig.Reservation) error { return nil }),
			}
			var readDone chan struct{}
			h, err := NewManagedHandler(cfg, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				if stage == "read" {
					readDone = make(chan struct{})
					go func() { defer close(readDone); _, _ = r.Body.Read(make([]byte, 1)) }()
					waitRenewal(t, raw.readEntered)
				}
			}))
			if err != nil {
				t.Fatal(err)
			}
			req := inboundHTTP(t, f)
			req.Body = raw
			done := make(chan struct{})
			go func() { defer close(done); h.ServeHTTP(httptest.NewRecorder(), req) }()
			waitRenewal(t, raw.closeEntered)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := h.Shutdown(ctx); !errors.Is(err, context.Canceled) {
				t.Fatal("shutdown lost body owner", err)
			}
			select {
			case <-done:
				t.Fatal("handler guard released early")
			default:
			}
			readOnce.Do(func() { close(raw.readRelease) })
			closeOnce.Do(func() { close(raw.closeRelease) })
			waitRenewal(t, done)
			if readDone != nil {
				waitRenewal(t, readDone)
			}
			if err := h.Shutdown(context.Background()); err != nil {
				t.Fatal(err)
			}
			if req.Body != raw || raw.closes.Load() != 1 {
				t.Fatal("original body replaced or close duplicated")
			}
		})
	}
}
