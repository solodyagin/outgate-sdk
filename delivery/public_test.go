package delivery

import (
	"context"
	"crypto/tls"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestMixedPublicAndSignedReverseHTTP3(t *testing.T) {
	f := setupAt(t, httpsig.Gateway, false, time.Now())
	var publicCalls, commits, dispatches atomic.Int32
	var denied atomic.Bool
	store := &reservationStore{entries: make(map[httpsig.ReplayKey]bool)}
	cfg := HandlerConfig{Verifier: f.verifier, NativeExpiry: true, ReplayNamespace: "mixed-recipient",
		Prepare: func(context.Context, *tls.ConnectionState, httpsig.Request) (Key, Binding, error) {
			return f.key, f.binding, nil
		},
		Authorize: func(context.Context, httpsig.Request, Verified) (time.Time, error) {
			if denied.Load() {
				return time.Time{}, ErrForbidden
			}
			return time.Now().Add(time.Second), nil
		},
		ReplayStore: replayFunc(func(ctx context.Context, r httpsig.Reservation) error { commits.Add(1); return store.Reserve(ctx, r) }),
		Public: &PublicConfig{Authorize: func(ctx context.Context, peer *tls.ConnectionState, meta httpsig.Request) (Binding, time.Time, error) {
			publicCalls.Add(1)
			if peer == nil || len(peer.VerifiedChains) == 0 || denied.Load() || meta.RawURI != "/api/items" {
				return Binding{}, time.Time{}, ErrForbidden
			}
			binding := f.binding
			binding.Caller = ""
			binding.GrantID = ""
			return binding, time.Now().Add(time.Second), nil
		}}}
	h, err := NewManagedHandler(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatches.Add(1)
		_, _, signed := FromContext(r.Context())
		binding, mount, public := PublicFromContext(r.Context())
		if signed == public {
			t.Error("delivery context is ambiguous")
		}
		if public && (binding.Caller != "" || binding.GrantID != "" || mount.OriginalRequestURI != "/api/items") {
			t.Error("public delivery invented a signed identity")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	if err != nil {
		t.Fatal(err)
	}
	client, origin := renewalReverseClient(t, h)
	unsigned := httptest.NewRequest("GET", "/api/items", nil)
	unsigned.Host = f.request.Authority
	send := func(r *http.Request, want int) {
		t.Helper()
		response := sendRenewalRequest(t, client, origin, r)
		defer response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("got %d want %d", response.StatusCode, want)
		}
	}
	send(unsigned, 204)
	signed := inboundHTTP(t, f)
	send(signed, 204)
	send(signed, 401)
	for _, name := range []string{"Signature", "Signature-Input", "X-Outgate-Caller-Service", "X-User-Id", "x-outgate-unknown"} {
		partial := unsigned.Clone(t.Context())
		partial.Header[name] = []string{""}
		send(partial, 401)
	}
	denied.Store(true)
	send(unsigned, 403)
	bad := unsigned.Clone(t.Context())
	bad.URL.Path = "/api/private"
	bad.RequestURI = "/api/private"
	send(bad, 403)
	if err = h.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if dispatches.Load() != 2 || publicCalls.Load() != 3 || commits.Load() != 2 {
		t.Fatal("wrong admission/replay/fallback counts", dispatches.Load(), publicCalls.Load(), commits.Load())
	}
}

func TestPublicConfigurationAndLeaseFailClosed(t *testing.T) {
	f := setupAt(t, httpsig.Gateway, false, time.Now())
	cfg := HandlerConfig{Verifier: f.verifier, ReplayNamespace: "public-test", NativeExpiry: true, Prepare: func(context.Context, *tls.ConnectionState, httpsig.Request) (Key, Binding, error) {
		return f.key, f.binding, nil
	}, Authorize: func(context.Context, httpsig.Request, Verified) (time.Time, error) {
		return time.Now().Add(time.Second), nil
	}, ReplayStore: replayFunc(func(context.Context, httpsig.Reservation) error { return nil })}
	for _, fault := range []string{"missing_callback", "no_native", "strip", "panic", "expired", "overlong", "caller", "foreign_prefix", "deny"} {
		t.Run(fault, func(t *testing.T) {
			c := cfg
			c.Public = &PublicConfig{Authorize: func(context.Context, *tls.ConnectionState, httpsig.Request) (Binding, time.Time, error) {
				b := f.binding
				b.Caller = ""
				b.GrantID = ""
				until := time.Now().Add(time.Second)
				switch fault {
				case "panic":
					panic("private material")
				case "expired":
					until = time.Now().Add(-time.Second)
				case "overlong":
					until = time.Now().Add(time.Minute)
				case "caller":
					b.Caller = "forged"
				case "foreign_prefix":
					b.Prefix = "/other"
				case "deny":
					return Binding{}, time.Time{}, ErrForbidden
				}
				return b, until, nil
			}}
			if fault == "missing_callback" {
				c.Public.Authorize = nil
			}
			if fault == "no_native" {
				c.NativeExpiry = false
			}
			if fault == "strip" {
				c.StripPrefix = true
			}
			dispatched := false
			h, err := NewHandler(c, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { dispatched = true }))
			if fault == "missing_callback" || fault == "no_native" || fault == "strip" {
				if err == nil {
					t.Fatal("invalid public configuration accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			client, origin := renewalReverseClient(t, h)
			r := httptest.NewRequest("GET", "/api/items", nil)
			r.Host = f.request.Authority
			response := sendRenewalRequest(t, client, origin, r)
			defer response.Body.Close()
			if dispatched || response.StatusCode < 400 {
				t.Fatal("invalid authority dispatched")
			}
		})
	}
}

func TestPublicLeaseAbortsNativeHTTP3AndRetainsOwner(t *testing.T) {
	f := setupAt(t, httpsig.Gateway, false, time.Now())
	cfg := renewalHandlerConfig(t, f)
	cfg.Renewal = nil
	cfg.BindRenewal = nil
	cfg.Public = &PublicConfig{Authorize: func(context.Context, *tls.ConnectionState, httpsig.Request) (Binding, time.Time, error) {
		binding := f.binding
		binding.Caller = ""
		binding.GrantID = ""
		return binding, time.Now().Add(100 * time.Millisecond), nil
	}}
	finished := make(chan struct{})
	h, err := NewManagedHandler(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(finished)
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	if err != nil {
		t.Fatal(err)
	}
	client, origin := renewalReverseClient(t, h)
	request := httptest.NewRequest("GET", "/api/items", nil)
	request.Host = f.request.Authority
	response := sendRenewalRequest(t, client, origin, request)
	defer response.Body.Close()
	if _, err = io.ReadAll(response.Body); err == nil {
		t.Fatal("expired public authority completed native IO normally")
	}
	if err = h.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-finished:
	default:
		t.Fatal("handler cleanup not joined")
	}
}
