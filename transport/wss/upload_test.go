package wss

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/sessionstate"
)

func uploadMuxPair(t *testing.T, handler http.Handler) (context.Context, *Mux, *Mux) {
	t.Helper()
	service, gateway := openPair(t)
	deadline := time.Now().Add(5 * time.Second)
	g, err := NewMux(gateway, sessionstate.Gateway, deadline, nil)
	must(t, err)
	s, err := NewMux(service, sessionstate.Service, deadline, handler)
	must(t, err)
	t.Cleanup(func() { s.Close(); g.Close(); s.Wait(); g.Wait() })
	must(t, s.PublishStatus())
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	t.Cleanup(cancel)
	waitUploadState(t, ctx, func() bool { return g.Snapshot().Phase == sessionstate.Ready })
	return ctx, g, s
}

func waitUploadState(t *testing.T, ctx context.Context, condition func() bool) {
	t.Helper()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for !condition() {
		select {
		case <-ctx.Done():
			t.Fatal("WSS upload state did not converge", ctx.Err())
		case <-ticker.C:
		}
	}
}

type blockedUpload struct {
	closeOnce sync.Once
	reading   chan struct{}
	closed    chan struct{}
	exited    chan struct{}
}

func (b *blockedUpload) Read([]byte) (int, error) {
	close(b.reading)
	<-b.closed
	close(b.exited)
	return 0, io.ErrClosedPipe
}

func (b *blockedUpload) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

func TestEarlyResponseStopsWSSUpload(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		name := "on handler return"
		if explicit {
			name = "on request body close"
		}
		t.Run(name, func(t *testing.T) {
			body := &blockedUpload{reading: make(chan struct{}), closed: make(chan struct{}), exited: make(chan struct{})}
			ctx, gateway, service := uploadMuxPair(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				<-body.reading
				if explicit {
					_ = r.Body.Close()
					// Keep the handler alive until the outbound reader was interrupted.
					select {
					case <-body.exited:
					case <-r.Context().Done():
						return
					}
				}
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = io.WriteString(w, "upload refused")
			}))
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://app.test/upload", body)
			must(t, err)
			response, err := gateway.RoundTrip(req)
			must(t, err)
			defer response.Body.Close()
			// Inspect cancellation while unread response bytes still own the stream.
			select {
			case <-body.exited:
			case <-ctx.Done():
				t.Fatal("request-only cancellation left the upload blocked")
			}
			data, err := io.ReadAll(response.Body)
			must(t, err)
			if response.StatusCode != http.StatusRequestEntityTooLarge || string(data) != "upload refused" {
				t.Fatalf("early response changed: %d %q", response.StatusCode, data)
			}
			waitUploadState(t, ctx, func() bool {
				return gateway.Snapshot().Streams.Active == 0 && service.Snapshot().Streams.Active == 0
			})
		})
	}
}

func TestLargeWSSUploadBackpressure(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		name := "content length"
		if chunked {
			name = "chunked"
		}
		t.Run(name, func(t *testing.T) {
			payload := strings.Repeat("streaming HTTP upload\n", 80_000)
			readStarted, resume := make(chan struct{}), make(chan struct{})
			ctx, gateway, service := uploadMuxPair(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/sibling" {
					_, _ = io.WriteString(w, "sibling")
					return
				}
				wantLength := int64(len(payload))
				if chunked {
					wantLength = -1
				}
				if r.ContentLength != wantLength || len(r.TransferEncoding) != 0 {
					t.Error("upload framing changed")
				}
				var first [1]byte
				if _, err := io.ReadFull(r.Body, first[:]); err != nil {
					return
				}
				close(readStarted)
				select {
				case <-resume:
				case <-r.Context().Done():
					return
				}
				data, err := io.ReadAll(r.Body)
				if err != nil || first[0] != payload[0] || !bytes.Equal(data, []byte(payload[1:])) {
					t.Error("upload payload changed", err)
					return
				}
				_, _ = io.WriteString(w, "complete")
			}))
			proxy := httptest.NewTLSServer(&httputil.ReverseProxy{
				Transport: gateway,
				Rewrite: func(req *httputil.ProxyRequest) {
					req.Out.URL.Scheme = "https"
					req.Out.URL.Host = "app.test"
				},
			})
			t.Cleanup(func() {
				proxy.CloseClientConnections()
				proxy.Close()
			})
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, proxy.URL+"/upload", strings.NewReader(payload))
			must(t, err)
			if chunked {
				req.ContentLength = -1 // net/http sends a chunked HTTP/1.1 body
			}
			type result struct {
				response *http.Response
				err      error
			}
			done := make(chan result, 1)
			go func() {
				response, err := proxy.Client().Do(req)
				done <- result{response, err}
			}()
			select {
			case <-readStarted:
			case got := <-done:
				t.Fatal("upload ended before handler received the body", got.err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			waitUploadState(t, ctx, func() bool {
				service.mu.Lock()
				defer service.mu.Unlock()
				stream := service.streams[1]
				return stream != nil && stream.input.Len() == service.window-1 && !stream.inEnded
			})

			sibling, err := http.NewRequestWithContext(ctx, http.MethodGet, proxy.URL+"/sibling", nil)
			must(t, err)
			response, err := proxy.Client().Do(sibling)
			must(t, err)
			data, err := io.ReadAll(response.Body)
			must(t, err)
			must(t, response.Body.Close())
			if string(data) != "sibling" {
				t.Fatalf("sibling response changed: %q", data)
			}
			deadline, _ := ctx.Deadline()
			must(t, gateway.BeginDrain(deadline))
			waitUploadState(t, ctx, func() bool {
				local, remote := gateway.Snapshot(), service.Snapshot()
				return local.PendingDrains == 0 && remote.Phase == sessionstate.Draining && remote.Streams.Active == 1
			})
			newRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://app.test/after-drain", nil)
			must(t, err)
			if _, err := gateway.RoundTrip(newRequest); !errors.Is(err, sessionstate.ErrState) {
				t.Fatalf("drain allowed a new assignment: %v", err)
			}
			close(resume)
			got := await(t, done)
			must(t, got.err)
			defer got.response.Body.Close()
			data, err = io.ReadAll(got.response.Body)
			must(t, err)
			if string(data) != "complete" {
				t.Fatalf("upload response changed: %q", data)
			}
		})
	}
}

func TestWSSRejectsAmbiguousUploadFraming(t *testing.T) {
	ctx, gateway, _ := uploadMuxPair(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("ambiguous upload reached the handler")
	}))
	for _, test := range []struct {
		codings []string
		length  int64
		header  string
	}{
		{[]string{"chunked"}, 12, ""},
		{[]string{"chunked"}, -1, "12"},
		{[]string{"gzip"}, -1, ""},
		{[]string{"gzip", "chunked"}, -1, ""},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://app.test/upload", strings.NewReader("known length"))
		must(t, err)
		req.TransferEncoding = test.codings
		req.ContentLength = test.length
		if test.header != "" {
			req.Header.Set("Content-Length", test.header)
		}
		if _, err := gateway.RoundTrip(req); !errors.Is(err, v1.ErrProtocol) {
			t.Fatalf("accepted Transfer-Encoding %v with length %d and Content-Length %q: %v", test.codings, test.length, test.header, err)
		}
	}
}
