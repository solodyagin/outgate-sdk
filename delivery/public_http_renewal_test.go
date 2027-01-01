package delivery

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/httpsig"
)

func TestPublicHTTPRenewalRequiresCompleteConfig(t *testing.T) {
	f := setupAt(t, httpsig.Gateway, false, time.Now())
	for _, mode := range []string{"no pool", "zero pool", "no callback", "no paths", "duplicate path", "session path overlap"} {
		t.Run(mode, func(t *testing.T) {
			cfg := renewalHandlerConfig(t, f)
			renewal := &PublicHTTPRenewalConfig{
				Paths: []string{"/api/items"}, Renewal: cfg.Renewal,
				Authorize: func(context.Context, *tls.ConnectionState, httpsig.Request) (Binding, RenewalAuthority, error) {
					return Binding{}, RenewalAuthority{}, ErrForbidden
				},
			}
			cfg.Public = &PublicConfig{
				Authorize: func(context.Context, *tls.ConnectionState, httpsig.Request) (Binding, time.Time, error) {
					return Binding{}, time.Time{}, ErrForbidden
				},
				HTTPRenewal: renewal,
			}
			switch mode {
			case "no pool":
				renewal.Renewal = nil
			case "zero pool":
				renewal.Renewal = &SecurityRenewal{}
			case "no callback":
				renewal.Authorize = nil
			case "no paths":
				renewal.Paths = nil
			case "duplicate path":
				renewal.Paths = append(renewal.Paths, renewal.Paths[0])
			case "session path overlap":
				// Path ownership is checked separately from the session's
				// callback and pool configuration.
				session := &PublicSessionConfig{WebSocketPaths: renewal.Paths}
				if renewal.valid(session) {
					t.Fatal("WebSocket path accepted for ordinary HTTP renewal")
				}
				return
			}
			if _, err := NewHandler(cfg, http.NotFoundHandler()); err == nil {
				t.Fatal("invalid public renewal configuration accepted")
			}
		})
	}
}

func TestPublicHTTPUploadRenewal(t *testing.T) {
	for _, mode := range []string{"known-length", "unknown-length", "revoked", "hard-expiry"} {
		t.Run(mode, func(t *testing.T) {
			expectReset := mode == "revoked" || mode == "hard-expiry"
			f := setupAt(t, httpsig.Gateway, false, time.Now())
			cfg := renewalHandlerConfig(t, f)
			pool := cfg.Renewal
			cfg.Renewal, cfg.BindRenewal = nil, nil
			var admits, dispatches atomic.Int32
			var revoked atomic.Bool
			firstLease := make(chan time.Time, 1)
			cfg.Public = &PublicConfig{
				Authorize: func(context.Context, *tls.ConnectionState, httpsig.Request) (Binding, time.Time, error) {
					return Binding{}, time.Time{}, ErrForbidden
				},
				HTTPRenewal: &PublicHTTPRenewalConfig{
					Paths: []string{"/api/items"}, Renewal: pool,
					Authorize: func(_ context.Context, _ *tls.ConnectionState, meta httpsig.Request) (Binding, RenewalAuthority, error) {
						admits.Add(1)
						if meta.Method != http.MethodPost || meta.RawURI != "/api/items" {
							return Binding{}, RenewalAuthority{}, ErrForbidden
						}
						binding := f.binding
						binding.Caller, binding.GrantID = "", ""
						now := time.Now()
						hard := now.Add(10 * time.Second)
						if mode == "hard-expiry" {
							hard = now.Add(time.Second)
						}
						initial := now.Add(400 * time.Millisecond)
						firstLease <- initial
						return binding, RenewalAuthority{
							ExpiresAt: hard, FreshUntil: initial,
							Check: func(context.Context) (time.Time, error) {
								if revoked.Load() {
									return time.Time{}, ErrForbidden
								}
								return minTime(time.Now().Add(time.Second), hard), nil
							},
						}, nil
					},
				},
			}
			const prefix = "upload prefix"
			const suffix = " and suffix"
			received := make(chan error, 1)
			handler, err := NewManagedHandler(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dispatches.Add(1)
				_, mount, public := PublicFromContext(r.Context())
				_, _, signed := FromContext(r.Context())
				_, user := PublicUserSession(r.Context())
				if !public || signed || user || mount.OriginalRequestURI != "/api/items" {
					t.Error("invalid public delivery context")
				}
				var head [len(prefix)]byte
				_, err := io.ReadFull(r.Body, head[:])
				if err == nil && string(head[:]) != prefix {
					err = fmt.Errorf("unexpected upload prefix %q", head)
				}
				received <- err
				if err != nil {
					return
				}
				tail, err := io.ReadAll(r.Body)
				if expectReset {
					cause := context.Cause(r.Context())
					if err == nil || (cause != ErrUnavailable && (mode != "hard-expiry" || cause != context.DeadlineExceeded)) {
						t.Error("expected security expiry to abort IO", err, cause)
					}
					return
				}
				if err != nil || string(tail) != suffix {
					t.Error("upload interrupted", string(tail), err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			if err != nil {
				t.Fatal(err)
			}
			client, origin := renewalReverseClient(t, handler)
			body, writer := io.Pipe()
			defer writer.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/api/items", body)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "known-length" {
				req.ContentLength = int64(len(prefix) + len(suffix))
			}
			result := make(chan error, 1)
			go func() {
				response, err := client.Do(req)
				if err == nil {
					response.Body.Close()
					if response.StatusCode != http.StatusNoContent {
						err = fmt.Errorf("unexpected upload status %d", response.StatusCode)
					} else if expectReset {
						err = fmt.Errorf("expired upload returned success")
					}
				} else if expectReset && ctx.Err() == nil {
					err = nil // Native stream reset while the request body is still open.
				}
				result <- err
			}()
			if _, err := io.WriteString(writer, prefix); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-received:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if pool.Active() != 1 {
				t.Fatal("open request must own the renewal slot")
			}
			second, err := client.Post(origin+"/api/items", "text/plain", strings.NewReader(""))
			if err != nil {
				t.Fatal(err)
			}
			second.Body.Close()
			if second.StatusCode != http.StatusTooManyRequests || second.Header.Get("Retry-After") != "1" {
				t.Fatal("second request bypassed renewal quota", second.StatusCode)
			}
			time.Sleep(time.Until(<-firstLease) + 20*time.Millisecond)
			if mode == "revoked" {
				revoked.Store(true)
			} else if !expectReset {
				if _, err := io.WriteString(writer, suffix); err != nil {
					t.Fatal(err)
				}
				writer.Close()
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			if err := handler.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			if pool.Active() != 0 || admits.Load() != 1 || dispatches.Load() != 1 {
				t.Fatal("leaked slot or repeated dispatch", pool.Active(), admits.Load(), dispatches.Load())
			}
		})
	}
}
