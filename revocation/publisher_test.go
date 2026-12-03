package revocation

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

func publisherFixture(t *testing.T, handler http.HandlerFunc) (PublisherConfig, *httptest.Server) {
	t.Helper()
	serverCert, clientCert, roots := syncTLS(t)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	t.Cleanup(server.Close)
	return PublisherConfig{Endpoint: server.URL + "/outgate/session-revocations", ServiceID: "target", TrustDomain: "outgate.test", Epoch: [32]byte{1}, Certificate: clientCert, ServerRoots: roots, GrantID: base64.RawURLEncoding.EncodeToString(make([]byte, 16)), CredentialExpiresAt: time.Now().Add(30 * time.Minute), MaxActive: 2}, server
}
func publisher(t *testing.T, c PublisherConfig) *Publisher {
	t.Helper()
	p, err := NewPublisher(t.Context(), c)
	must(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		must(t, p.Shutdown(ctx))
	})
	return p
}
func publisherCommand() v1.SessionRevocationRequest {
	return v1.SessionRevocationRequest{Epoch: hex.EncodeToString(append([]byte{1}, make([]byte, 31)...)), ExpectedRevision: 1, Reason: "logout", Kind: "sid", Issuer: "https://issuer.example", Value: "private-session", ExpiresAt: v1.U64(time.Now().Add(time.Hour).Unix())}
}
func publisherKey(at time.Time) string {
	stamp := fmt.Sprintf("%012x", at.UnixMilli())
	return stamp[:8] + "-" + stamp[8:] + "-7000-8000-000000000001"
}
func replyPublication(w http.ResponseWriter, key string, command v1.SessionRevocationRequest) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v1.SessionRevocationReceipt{OperationID: key, Epoch: command.Epoch, Revision: command.ExpectedRevision + 1})
}
func readPublisherCommand(t *testing.T, r *http.Request) v1.SessionRevocationRequest {
	t.Helper()
	data, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	must(t, err)
	command, err := v1.DecodeSessionRevocationRequest(data)
	must(t, err)
	return command
}

func TestPublisherMTLSExactCommandsDetachedCredentialsAndExpiredItemRetry(t *testing.T) {
	var calls atomic.Int32
	key := publisherKey(time.Now())
	command := publisherCommand()
	command.ExpiresAt = 1 // emulate recovery of an already committed old payload
	c, _ := publisherFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.URL.RequestURI() != "/outgate/session-revocations" || r.ProtoMajor != 1 || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Idempotency-Key") != key || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Outgate-Deployment-Grant-ID") != base64.RawURLEncoding.EncodeToString(make([]byte, 16)) || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Signature") != "" {
			t.Error("request lost fixed mTLS/command binding")
		}
		decoded := readPublisherCommand(t, r)
		if decoded != command {
			t.Error("command mutated")
		}
		replyPublication(w, key, decoded)
	})
	p := publisher(t, c)
	// The installed snapshot must not alias caller-owned certificate/key/roots.
	c.Certificate.Certificate[0][0] ^= 1
	c.Certificate.PrivateKey.(*ecdsa.PrivateKey).D.SetInt64(0)
	if p.transport.Proxy != nil || p.transport.ForceAttemptHTTP2 || !p.transport.DisableKeepAlives {
		t.Fatal("implicit routing/retry enabled")
	}
	if p.transport.TLSClientConfig.RootCAs == c.ServerRoots {
		t.Fatal("roots were borrowed")
	}
	result, err := p.Publish(t.Context(), key, command)
	must(t, err)
	if result.OperationID != key || result.Epoch != command.Epoch || result.Revision != 2 {
		t.Fatal("receipt binding")
	}
	_, err = p.Publish(t.Context(), key, command)
	must(t, err)
	if calls.Load() != 2 {
		t.Fatal("unexpected retry/worker")
	}
}

func TestPublisherLostReceiptIsUncertainAndManualRetryIsExplicit(t *testing.T) {
	var calls atomic.Int32
	var once sync.Once
	var committed v1.SessionRevocationRequest
	key := publisherKey(time.Now())
	c, _ := publisherFixture(t, func(w http.ResponseWriter, r *http.Request) {
		decoded := readPublisherCommand(t, r)
		once.Do(func() { committed = decoded })
		if decoded != committed || r.Header.Get("Idempotency-Key") != key {
			t.Error("manual retry changed command")
		}
		if calls.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			must(t, err)
			conn.Close()
			return
		}
		replyPublication(w, key, decoded)
	})
	p := publisher(t, c)
	command := publisherCommand()
	result, err := p.Publish(t.Context(), key, command)
	if !errors.Is(err, ErrPublicationUncertain) || result != (v1.SessionRevocationReceipt{}) || calls.Load() != 1 {
		t.Fatal("lost response retried or guessed success", err, calls.Load())
	}
	result, err = p.Publish(t.Context(), key, command)
	must(t, err)
	if result.Revision != 2 || calls.Load() != 2 {
		t.Fatal("explicit retry did not recover original operation")
	}
}

func TestPublisherRejectsRedirectAndDoesNotForwardCredentials(t *testing.T) {
	var redirected atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Add(1) }))
	defer other.Close()
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			c, _ := publisherFixture(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", other.URL)
				w.WriteHeader(status)
			})
			p := publisher(t, c)
			_, err := p.Publish(t.Context(), publisherKey(time.Now()), publisherCommand())
			if !errors.Is(err, ErrPublicationUncertain) || redirected.Load() != 0 {
				t.Fatal("redirect followed", err)
			}
		})
	}
}

func TestPublisherClosedErrorCodeStatusMapping(t *testing.T) {
	for _, code := range []string{"invalid_request", "unauthenticated", "forbidden", "epoch_mismatch", "revision_conflict", "operation_conflict", "operation_expired", "body_too_large", "unsupported_media_type", "method_not_allowed", "rate_limited", "unavailable"} {
		t.Run(code, func(t *testing.T) {
			var calls atomic.Int32
			status := publicationStatus(code)
			c, _ := publisherFixture(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				if status == 429 || status == 503 {
					w.Header().Set("Retry-After", "1")
				}
				if status == 405 {
					w.Header().Set("Allow", "POST")
				}
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(v1.SessionRevocationError{Code: code})
			})
			p := publisher(t, c)
			result, err := p.Publish(t.Context(), publisherKey(time.Now()), publisherCommand())
			var rejection *PublicationError
			if !errors.As(err, &rejection) || rejection.Code() != code || rejection.StatusCode() != status || result != (v1.SessionRevocationReceipt{}) || calls.Load() != 1 {
				t.Fatal("safe rejection lost status/code or retried", err)
			}
			if strings.Contains(err.Error(), "private-session") || strings.Contains(err.Error(), c.Endpoint) || strings.Contains(err.Error(), c.GrantID) {
				t.Fatal("error leaked request")
			}
		})
	}
}

func TestPublisherInvalidResponseNeverProvesCommitOrRejection(t *testing.T) {
	for _, mode := range []string{"key", "epoch", "revision", "overflow", "unknown-field", "unknown-error", "wrong-error-status", "media", "encoding", "cache", "etag", "oversize", "chunked-oversize", "trailer", "retry-after", "allow", "duplicate-media", "truncated-framing", "header-count"} {
		t.Run(mode, func(t *testing.T) {
			key := publisherKey(time.Now())
			command := publisherCommand()
			c, _ := publisherFixture(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				receipt := v1.SessionRevocationReceipt{OperationID: key, Epoch: command.Epoch, Revision: 2}
				switch mode {
				case "key":
					receipt.OperationID = publisherKey(time.Now().Add(-time.Hour))
				case "epoch":
					receipt.Epoch = strings.Repeat("02", 32)
				case "revision":
					receipt.Revision = 3
				case "unknown-field":
					_, _ = io.WriteString(w, `{"operation_id":"`+key+`","epoch":"`+command.Epoch+`","revision":"2","private":"data"}`)
					return
				case "unknown-error":
					w.WriteHeader(409)
					_, _ = io.WriteString(w, `{"code":"private-diagnostic"}`)
					return
				case "wrong-error-status":
					w.WriteHeader(503)
					_, _ = io.WriteString(w, `{"code":"revision_conflict"}`)
					return
				case "truncated-framing":
					data, _ := v1.EncodeSessionRevocationReceipt(receipt)
					w.Header().Set("Content-Length", fmt.Sprint(len(data)+1))
					_, _ = w.Write(data)
					return
				case "header-count":
					for i := range 101 {
						w.Header().Set(fmt.Sprintf("X-Test-%d", i), "x")
					}
				case "media":
					w.Header().Set("Content-Type", "text/plain")
				case "duplicate-media":
					w.Header().Add("Content-Type", "application/json")
				case "encoding":
					w.Header().Set("Content-Encoding", "gzip")
				case "cache":
					w.Header().Del("Cache-Control")
				case "etag":
					w.Header().Set("ETag", "\"test\"")
				case "oversize":
					w.Header().Set("Content-Length", "8193")
					_, _ = io.WriteString(w, strings.Repeat(" ", 8193))
					return
				case "chunked-oversize":
					w.(http.Flusher).Flush()
					_, _ = io.WriteString(w, strings.Repeat(" ", 8193))
					return
				case "trailer":
					w.Header().Set("Trailer", "X-Diagnostic")
					w.Header().Set("X-Diagnostic", "private")
				case "retry-after":
					w.WriteHeader(429)
					_, _ = io.WriteString(w, `{"code":"rate_limited"}`)
					return
				case "allow":
					w.WriteHeader(405)
					_, _ = io.WriteString(w, `{"code":"method_not_allowed"}`)
					return
				}
				_ = json.NewEncoder(w).Encode(receipt)
			})
			if mode == "overflow" {
				command.ExpectedRevision = v1.U64(math.MaxUint64)
			}
			p := publisher(t, c)
			result, err := p.Publish(t.Context(), key, command)
			if !errors.Is(err, ErrPublicationUncertain) || result != (v1.SessionRevocationReceipt{}) {
				t.Fatal("invalid response trusted", err)
			}
		})
	}
}

func TestPublisherLocalFencesDoNotSend(t *testing.T) {
	var calls atomic.Int32
	c, _ := publisherFixture(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1) })
	p := publisher(t, c)
	for _, mode := range []string{"epoch", "body", "key", "future-key", "old-key", "canceled", "escaped-body-limit", "expired-credential"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			command := publisherCommand()
			key := publisherKey(time.Now())
			switch mode {
			case "epoch":
				command.Epoch = strings.Repeat("02", 32)
			case "escaped-body-limit":
				command.Issuer = strings.Repeat("<", 2048)
			case "body":
				command.Value = "bad\nvalue"
			case "key":
				key = "not-a-key"
			case "future-key":
				key = publisherKey(time.Now().Add(time.Minute))
			case "old-key":
				key = publisherKey(time.Now().Add(-31 * 24 * time.Hour))
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "expired-credential":
				p.expires = time.Now().Add(-time.Second)
			}
			_, err := p.Publish(ctx, key, command)
			if err == nil || errors.Is(err, ErrPublicationUncertain) || calls.Load() != 0 {
				t.Fatal("local failure sent a command", err)
			}
		})
	}
}

func TestPublisherTrustAndConfiguration(t *testing.T) {
	c, _ := publisherFixture(t, func(http.ResponseWriter, *http.Request) {})
	for _, mutate := range []func(*PublisherConfig){
		func(c *PublisherConfig) { c.Epoch = [32]byte{} }, func(c *PublisherConfig) { c.MaxActive = 0 }, func(c *PublisherConfig) { c.Timeout = 3 * time.Second }, func(c *PublisherConfig) { c.Endpoint = "http://localhost/outgate/session-revocations" }, func(c *PublisherConfig) { c.Endpoint += "?" }, func(c *PublisherConfig) { c.Endpoint += "#x" }, func(c *PublisherConfig) {
			c.Endpoint = strings.Replace(c.Endpoint, "session-revocations", "%73ession-revocations", 1)
		}, func(c *PublisherConfig) { c.GrantID = "secret.grant" }, func(c *PublisherConfig) { c.ServerRoots = x509.NewCertPool() }, func(c *PublisherConfig) { c.ServiceID = "foreign" }, func(c *PublisherConfig) { c.TrustDomain = "foreign.example" }, func(c *PublisherConfig) { c.CredentialExpiresAt = time.Time{} },
	} {
		bad := c
		mutate(&bad)
		if p, err := NewPublisher(t.Context(), bad); err == nil {
			p.Shutdown(t.Context())
			t.Fatal("incomplete authority accepted")
		}
	}
	var zero Publisher
	if _, err := zero.Publish(t.Context(), "", publisherCommand()); !errors.Is(err, ErrConfig) {
		t.Fatal("zero publisher accepted", err)
	}
	for _, badRoots := range []bool{false, true} {
		bad := c
		if badRoots {
			_, _, bad.ServerRoots = syncTLS(t)
		} else {
			bad.Endpoint = strings.Replace(c.Endpoint, "127.0.0.1", "localhost", 1)
		}
		p := publisher(t, bad)
		_, err := p.Publish(t.Context(), publisherKey(time.Now()), publisherCommand())
		if !errors.Is(err, ErrPublicationUncertain) {
			t.Fatal("untrusted server accepted", err)
		}
	}
}

type publisherBlockedBody struct {
	io.ReadCloser
	once             sync.Once
	mode             string
	entered, release chan struct{}
}

func (b *publisherBlockedBody) Read(p []byte) (int, error) {
	if b.mode == "read" {
		b.once.Do(func() { close(b.entered); <-b.release })
	}
	return b.ReadCloser.Read(p)
}
func (b *publisherBlockedBody) Close() error {
	if b.mode == "close" {
		b.once.Do(func() { close(b.entered); <-b.release })
	}
	return b.ReadCloser.Close()
}

func TestPublisherRetainsAdmissionThroughReadCloseAndShutdown(t *testing.T) {
	for _, mode := range []string{"read", "close", "upload-close"} {
		t.Run(mode, func(t *testing.T) {
			command := publisherCommand()
			key := publisherKey(time.Now())
			c, _ := publisherFixture(t, func(w http.ResponseWriter, r *http.Request) { replyPublication(w, key, command) })
			c.Timeout = 200 * time.Millisecond
			c.MaxActive = 1
			p := publisher(t, c)
			entered, release := make(chan struct{}), make(chan struct{})
			var released atomic.Bool
			unblock := func() {
				if released.CompareAndSwap(false, true) {
					close(release)
				}
			}
			defer unblock()
			if mode == "upload-close" {
				p.client.Transport = syncRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.GetBody != nil || r.ContentLength == 0 {
						t.Error("rewindable/empty command could enable a transport retry")
					}
					data, _ := v1.EncodeSessionRevocationReceipt(v1.SessionRevocationReceipt{OperationID: key, Epoch: command.Epoch, Revision: 2})
					go func() { close(entered); <-release; _ = r.Body.Close() }()
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}, Body: io.NopCloser(strings.NewReader(string(data))), TLS: &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{p.transport.TLSClientConfig.Certificates[0].Leaf}}}}, nil
				})
			} else {
				p.client.Transport = syncRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					response, err := p.transport.RoundTrip(r)
					if err == nil {
						response.Body = &publisherBlockedBody{ReadCloser: response.Body, mode: mode, entered: entered, release: release}
					}
					return response, err
				})
			}
			done := make(chan error, 1)
			go func() { _, err := p.Publish(t.Context(), key, command); done <- err }()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("HTTP owner not entered")
			}
			_, err := p.Publish(t.Context(), key, command)
			if !errors.Is(err, ErrInUse) {
				t.Fatal("active limit released a live owner", err)
			}
			// Wait beyond the attempt deadline without releasing the actual I/O owner.
			time.Sleep(250 * time.Millisecond)
			select {
			case err := <-done:
				t.Fatal("deadline released blocked HTTP cleanup", err)
			default:
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			err = p.Shutdown(ctx)
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("shutdown ignored actual cleanup", err)
			}
			unblock()
			select {
			case err := <-done:
				if !errors.Is(err, ErrPublicationUncertain) {
					t.Fatal("late cleanup guessed commit", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("cleanup did not join")
			}
			must(t, p.Shutdown(t.Context()))
			if _, err := p.Publish(t.Context(), key, command); !errors.Is(err, ErrUnavailable) {
				t.Fatal("closed publisher admitted work", err)
			}
		})
	}
}

func TestPublisherNativeTimeoutAndCredentialBounds(t *testing.T) {
	for _, mode := range []string{"timeout", "credential"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			defer close(release)
			c, _ := publisherFixture(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				select {
				case <-r.Context().Done():
				case <-release:
				}
			})
			limit := 300 * time.Millisecond
			if mode == "timeout" {
				c.Timeout = limit
			} else {
				limit = time.Second
				c.CredentialExpiresAt = time.Now().Add(limit)
			}
			p := publisher(t, c)
			start := time.Now()
			result, err := p.Publish(t.Context(), publisherKey(time.Now()), publisherCommand())
			if !errors.Is(err, ErrPublicationUncertain) || result != (v1.SessionRevocationReceipt{}) || calls.Load() != 1 || time.Since(start) > limit+time.Second {
				t.Fatal("HTTP deadline retried/guessed or ignored hard bound", err, calls.Load())
			}
		})
	}
}

func TestPublicationKeyWindowBoundaries(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	for _, c := range []struct {
		at    time.Time
		valid bool
	}{{now.Add(30 * time.Second), true}, {now.Add(30*time.Second + time.Millisecond), false}, {now.Add(-30 * 24 * time.Hour), true}, {now.Add(-30*24*time.Hour - time.Millisecond), false}} {
		if publicationKeyCurrent(publisherKey(c.at), now) != c.valid {
			t.Fatal("UUIDv7 time window boundary")
		}
	}
}

func TestPublisherAbsoluteDeadlineDoesNotDependOnContextTimer(t *testing.T) {
	start := time.Now().UTC()
	hard := start.Add(time.Hour)
	ctx, cancel := context.WithDeadline(t.Context(), hard)
	defer cancel()
	p := &Publisher{ctx: context.Background(), notBefore: start.Add(-time.Hour), expires: hard.Add(time.Hour)}
	// The real context is still live. Model observation just before/at/after its
	// deadline independently of whether a timer goroutine has published cancel.
	for _, c := range []struct {
		now   time.Time
		valid bool
	}{{start, true}, {hard.Add(-time.Nanosecond), true}, {hard, false}, {hard.Add(time.Nanosecond), false}, {start.Add(-time.Nanosecond), false}} {
		if ctx.Err() != nil {
			t.Fatal("test context canceled unexpectedly")
		}
		if p.current(ctx, start, c.now) != c.valid {
			t.Fatal("absolute publication deadline boundary", c.now, c.valid)
		}
	}
}

func TestPublisherExactResponseBoundAndMaximumRevision(t *testing.T) {
	key := publisherKey(time.Now())
	command := publisherCommand()
	command.ExpectedRevision = v1.U64(math.MaxUint64 - 1)
	c, _ := publisherFixture(t, func(w http.ResponseWriter, r *http.Request) {
		decoded := readPublisherCommand(t, r)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		data, err := v1.EncodeSessionRevocationReceipt(v1.SessionRevocationReceipt{OperationID: key, Epoch: decoded.Epoch, Revision: v1.U64(math.MaxUint64)})
		must(t, err)
		_, _ = io.WriteString(w, string(data)+strings.Repeat(" ", 8192-len(data)))
	})
	p := publisher(t, c)
	receipt, err := p.Publish(t.Context(), key, command)
	must(t, err)
	if uint64(receipt.Revision) != math.MaxUint64 {
		t.Fatal("maximum committed revision truncated")
	}
}
