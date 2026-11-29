package delivery

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/httpsig"
)

func TestManagedHandlerShutdownWaitsForActualExecution(t *testing.T) {
	for _, stage := range []string{"prepare", "authorize", "replay", "handler"} {
		t.Run(stage, func(t *testing.T) {
			f := setupAt(t, httpsig.Gateway, false, time.Now())
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			defer once.Do(func() { close(release) })
			block := func() { close(entered); <-release }
			cfg := HandlerConfig{Verifier: f.verifier, ReplayNamespace: "instance-1",
				Prepare: func(context.Context, *tls.ConnectionState, httpsig.Request) (Key, Binding, error) {
					if stage == "prepare" {
						block()
					}
					return f.key, f.binding, nil
				},
				Authorize: func(context.Context, httpsig.Request, Verified) (time.Time, error) {
					if stage == "authorize" {
						block()
					}
					return time.Now().Add(time.Second), nil
				},
				ReplayStore: replayFunc(func(context.Context, httpsig.Reservation) error {
					if stage == "replay" {
						block()
					}
					return nil
				}),
			}
			h, err := NewManagedHandler(cfg, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				if stage == "handler" {
					block()
				}
			}))
			if err != nil {
				t.Fatal(err)
			}
			req := inboundHTTP(t, f)
			ctx, cancel := context.WithCancel(req.Context())
			defer cancel()
			done := make(chan struct{})
			go func() { defer close(done); h.ServeHTTP(httptest.NewRecorder(), req.WithContext(ctx)) }()
			waitRenewal(t, entered)
			cancel()
			wait, cancelWait := context.WithCancel(context.Background())
			cancelWait()
			if err := h.Shutdown(wait); !errors.Is(err, context.Canceled) {
				t.Fatal("lost active ownership", err)
			}
			// Drain is permanent even though the first shutdown wait timed out.
			for _, proto := range []int{1, 2} {
				r := inboundHTTP(t, f)
				r.ProtoMajor = proto
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != 503 || w.Header().Get("Retry-After") != "1" {
					t.Fatal("drain admitted request")
				}
				if (w.Header().Get("Connection") == "close") != (proto == 1) {
					t.Fatal("incorrect protocol closure")
				}
			}
			stopped := make(chan struct{})
			go func() { _ = h.Shutdown(context.Background()); close(stopped) }()
			select {
			case <-stopped:
				t.Fatal("shutdown abandoned live callback")
			default:
			}
			once.Do(func() { close(release) })
			waitRenewal(t, done)
			waitRenewal(t, stopped)
			if err := h.Shutdown(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestManagedHandlerValidation(t *testing.T) {
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if h, err := NewManagedHandler(HandlerConfig{}, next); h != nil || err == nil {
		t.Fatal("invalid config accepted")
	}
	if h, err := NewHandler(HandlerConfig{}, next); h != nil || err == nil {
		t.Fatal("invalid handler must return nil interface")
	}
}
