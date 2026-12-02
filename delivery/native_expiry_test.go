package delivery

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/httpsig"
)

func TestNativeExpiryRequiresCapabilityBeforeReplay(t *testing.T) {
	f := setupAt(t, httpsig.Gateway, false, time.Now())
	var commits atomic.Int32
	cfg := HandlerConfig{Verifier: f.verifier, ReplayNamespace: "instance-1", NativeExpiry: true,
		Prepare: func(context.Context, *tls.ConnectionState, httpsig.Request) (Key, Binding, error) {
			return f.key, f.binding, nil
		},
		Authorize: func(context.Context, httpsig.Request, Verified) (time.Time, error) {
			return time.Now().Add(time.Second), nil
		},
		ReplayStore: replayFunc(func(context.Context, httpsig.Reservation) error { commits.Add(1); return nil }),
	}
	h, err := NewHandler(cfg, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unsupported transport dispatched") }))
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, inboundHTTP(t, f))
	if w.Code != 503 || commits.Load() != 0 {
		t.Fatal("unsupported transport consumed replay", w.Code, commits.Load())
	}
}

type expiryWriter struct {
	http.ResponseWriter
	entered, release chan struct{}
	writes           atomic.Int32
}

func (w *expiryWriter) SetReadDeadline(time.Time) error  { close(w.entered); <-w.release; return nil }
func (w *expiryWriter) SetWriteDeadline(time.Time) error { w.writes.Add(1); return nil }
func TestNativeExpiryStopJoinsCallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	w := &expiryWriter{entered: make(chan struct{}), release: make(chan struct{})}
	stop := watchNativeExpiry(ctx, w)
	cancel()
	waitRenewal(t, w.entered)
	done := make(chan struct{})
	go func() { stop(); close(done) }()
	select {
	case <-done:
		t.Fatal("writer ownership lost")
	default:
	}
	close(w.release)
	waitRenewal(t, done)
	if w.writes.Load() != 1 {
		t.Fatal("write direction not expired")
	}
}

func TestNativeExpiryInterruptsRealUpload(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "http1", true: "http2"}[h2], func(t *testing.T) {
			entered, readDone := make(chan struct{}), make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/sibling" {
					_, _ = io.WriteString(w, "ok")
					return
				}
				d, ok := deadlineWriter(w)
				if !ok {
					t.Error("missing native support")
					return
				}
				stop := watchNativeExpiry(ctx, d)
				defer stop()
				close(entered)
				_, err := r.Body.Read(make([]byte, 1))
				if err == nil {
					t.Error("expired upload Read succeeded")
				}
				close(readDone)
			}))
			server.EnableHTTP2 = h2
			server.StartTLS()
			defer server.Close()
			client := server.Client()
			reader, writer := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			request, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+"/blocked", reader)
			if err != nil {
				t.Fatal(err)
			}
			requestDone := make(chan struct{})
			go func() {
				defer close(requestDone)
				resp, _ := client.Do(request)
				if resp != nil {
					_ = resp.Body.Close()
				}
			}()
			waitRenewal(t, entered)
			// A sibling remains usable while the upload is blocked.
			resp, err := client.Get(server.URL + "/sibling")
			if err != nil {
				t.Fatal(err)
			}
			if (resp.ProtoMajor == 2) != h2 {
				t.Fatal("wrong negotiated protocol")
			}
			_ = resp.Body.Close()
			cancel()
			waitRenewal(t, readDone)
			_ = writer.Close()
			waitRenewal(t, requestDone)
			resp, err = client.Get(server.URL + "/sibling")
			if err != nil {
				t.Fatal("sibling lost", err)
			}
			data, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || string(data) != "ok" {
				t.Fatal("sibling failed", err)
			}
		})
	}
}

type countedDeadlines struct{ reads, writes atomic.Int32 }

func (w *countedDeadlines) SetReadDeadline(time.Time) error  { w.reads.Add(1); return nil }
func (w *countedDeadlines) SetWriteDeadline(time.Time) error { w.writes.Add(1); return nil }

func TestNativeExpiryStopPreservesCancellation(t *testing.T) {
	for range 1000 {
		ctx, cancel := context.WithCancel(context.Background())
		w := &countedDeadlines{}
		stop := watchNativeExpiry(ctx, w)
		cancel()
		stop()
		if w.reads.Load() != 1 || w.writes.Load() != 1 {
			t.Fatal("cleanup suppressed native expiry")
		}
	}
}
