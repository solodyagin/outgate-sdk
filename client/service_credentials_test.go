package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate-sdk/sessionstate"
)

func TestOutgoingCredentialTargets(t *testing.T) {
	e := dialEnv(t)
	caller := e.config.Register.ServiceID
	leaf, err := x509.ParseCertificate(e.snapshot.Certificate.Certificate[0])
	must(t, err)
	hash := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	grant, _, _ := bytes.Cut(e.snapshot.Credential, []byte("."))
	targets := []revocation.CredentialEntry{
		{ServiceID: caller, Kind: "spki_sha256", Value: hex.EncodeToString(hash[:])},
		{ServiceID: caller, Kind: "certificate_serial", Value: "3"},
		{ServiceID: caller, Kind: "grant_id", Value: string(grant)},
		{ServiceID: "target-service", Kind: "service"},
		{ServiceID: caller, Kind: "hmac_key_id", Value: serviceHTTPKey().ID},
	}
	var reject atomic.Int32
	var dispatched atomic.Int32
	server := serviceHTTPServer(t, e, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { dispatched.Add(1) }))
	check := func(ctx context.Context, entry revocation.CredentialEntry) (time.Time, error) {
		i := int(reject.Load())
		if i < len(targets) && entry == targets[i] {
			return time.Time{}, revocation.ErrCredentialRevoked
		}
		switch i {
		case len(targets):
			return time.Time{}, nil
		case len(targets) + 1:
			return time.Now().Add(6 * time.Second), nil
		case len(targets) + 2:
			return time.Now().Add(-time.Second), nil
		}
		return time.Now().Add(time.Second), nil
	}
	c, _ := readyServiceHTTP(t, e, ServiceHTTPConfig{ServerRoots: e.config.ServerRoots, SigningKey: serviceHTTPKey(), CheckCredential: check})
	h, err := c.ServiceHTTPClient(server.URL)
	must(t, err)
	for i := range len(targets) + 3 {
		reject.Store(int32(i))
		_, err = h.Do(httpRequest(t, "GET", server.URL+"/", nil))
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != SecurityFailure || dispatched.Load() != 0 {
			t.Fatal(i, err, dispatched.Load())
		}
	}
}

func TestOutgoingCredentialStream(t *testing.T) {
	for _, mode := range []string{"hmac", "caller", "target", "unavailable", "blocked", "gateway-serial", "gateway-service", "gateway-blocked"} {
		t.Run(mode, func(t *testing.T) {
			e := dialEnv(t)
			caller := e.config.Register.ServiceID
			cfg := revocation.CredentialSQLiteConfig{Path: filepath.Join(t.TempDir(), "credential.db"), ServiceID: caller, Owners: []string{caller, "target-service", "gateway-owner"}, Epoch: [32]byte{1}, Capacity: 16, MaxBatch: 16}
			must(t, revocation.InitializeCredentialSQLite(t.Context(), cfg))
			store, err := revocation.OpenCredentialSQLite(t.Context(), cfg)
			must(t, err)
			t.Cleanup(func() { must(t, store.Close()) })
			apply := func(cursor uint64, entries ...revocation.CredentialEntry) {
				now := time.Now().Truncate(time.Second)
				must(t, store.Apply(t.Context(), revocation.CredentialUpdate{Epoch: cfg.Epoch, Full: true, Cursor: cursor, ObservedAt: now, ValidUntil: now.Add(5 * time.Second), Entries: entries}))
			}
			apply(1)
			var calls, dispatch atomic.Int32
			entered, release, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
			defer close(release)
			check := func(ctx context.Context, entry revocation.CredentialEntry) (time.Time, error) {
				owner := caller
				if mode == "gateway-serial" || mode == "gateway-service" || mode == "gateway-blocked" {
					owner = "gateway-owner"
				}
				if entry.ServiceID == owner && entry.Kind == "spki_sha256" && calls.Add(1) == 2 {
					close(entered)
					if mode == "blocked" || mode == "gateway-blocked" {
						<-release
					}
				}
				return store.CheckCredentialFreshness(ctx, entry)
			}
			server := serviceHTTPServer(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if dispatch.Add(1) != 1 {
					t.Error("repeated dispatch")
					return
				}
				verifyHTTPCall(t, e, r)
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, ": open\n\n")
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				close(ended)
				// A normal handler return would race cancellation with a final HTTP chunk.
				panic(http.ErrAbortHandler)
			}))
			c, _ := readyServiceHTTP(t, e, ServiceHTTPConfig{ServerRoots: e.config.ServerRoots, SigningKey: serviceHTTPKey(), MaxConcurrent: 1, CheckCredential: check, GatewayCredential: &GatewayCredentialBinding{Origin: server.URL, Owner: "gateway-owner"}})
			h, err := c.ServiceHTTPClient(server.URL)
			must(t, err)
			resp, err := h.Do(httpRequest(t, "GET", server.URL+"/", nil))
			must(t, err)
			defer resp.Body.Close()
			// Establish an active reader before the renewal that will cancel the call.
			prefix := make([]byte, len(": open\n\n"))
			_, err = io.ReadFull(resp.Body, prefix)
			must(t, err)
			if string(prefix) != ": open\n\n" {
				t.Fatal("missing SSE prelude")
			}
			readDone := make(chan error, 1)
			go func() { _, readErr := io.Copy(io.Discard, resp.Body); readDone <- readErr }()
			await(t, entered)
			start := time.Now()
			switch mode {
			case "gateway-serial":
				apply(2, revocation.CredentialEntry{ServiceID: "gateway-owner", Kind: "certificate_serial", Value: "2"})
			case "gateway-service":
				apply(2, revocation.CredentialEntry{ServiceID: "gateway-owner", Kind: "service"})
			case "hmac":
				apply(2, revocation.CredentialEntry{ServiceID: caller, Kind: "hmac_key_id", Value: serviceHTTPKey().ID})
			case "caller":
				apply(2, revocation.CredentialEntry{ServiceID: caller, Kind: "service"})
			case "target":
				apply(2, revocation.CredentialEntry{ServiceID: "target-service", Kind: "service"})
			case "unavailable":
				store.Invalidate()
			}
			await(t, ended)
			if await(t, readDone) == nil {
				t.Fatal("unexpected clean EOF")
			}
			if time.Since(start) > 5*time.Second || dispatch.Load() != 1 {
				t.Fatal("late cancellation or retry")
			}
			if mode != "unavailable" {
				position, err := store.Position(t.Context())
				must(t, err)
				if position.FullRequired {
					t.Fatal("stream cancellation invalidated the shared snapshot")
				}
			}
			if mode == "blocked" || mode == "gateway-blocked" {
				_, err = h.Do(httpRequest(t, "GET", server.URL+"/", nil))
				var failure *Error
				if !errors.As(err, &failure) || failure.Code != CallQuotaExceeded || calls.Load() != 2 {
					t.Fatal("lost checker owner", err)
				}
			}
		})
	}
}

func TestOutgoingCredentialAdmissionOwner(t *testing.T) {
	e := dialEnv(t)
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	check := func(context.Context, revocation.CredentialEntry) (time.Time, error) {
		close(entered)
		<-release
		return time.Now().Add(time.Second), nil
	}
	c, _ := readyServiceHTTP(t, e, ServiceHTTPConfig{ServerRoots: e.config.ServerRoots, SigningKey: serviceHTTPKey(), MaxConcurrent: 1, CheckCredential: check})
	h, err := c.ServiceHTTPClient("https://127.0.0.1")
	must(t, err)
	req := httpRequest(t, "GET", "https://127.0.0.1/", nil)
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := h.Do(req.WithContext(ctx)); done <- err }()
	await(t, entered)
	cancel()
	if await(t, done) == nil {
		t.Fatal("accepted canceled probe")
	}
	_, err = h.Do(req)
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != CallQuotaExceeded {
		t.Fatal("lost admission owner", err)
	}
}

func TestOutgoingCredentialDiscovery(t *testing.T) {
	e := dialEnv(t)
	server := serviceHTTPServer(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verifyDiscoveryAuth(t, r)
		writeDiscovery(w, 1, "/api/v1")
	}))
	var checks atomic.Int32
	check := func(_ context.Context, entry revocation.CredentialEntry) (time.Time, error) {
		if entry.Kind == "hmac_key_id" {
			return time.Time{}, revocation.ErrCredentialRevoked
		}
		checks.Add(1)
		return time.Now().Add(5 * time.Second), nil
	}
	c, _ := readyServiceHTTP(t, e, ServiceHTTPConfig{ServerRoots: e.config.ServerRoots, SigningKey: serviceHTTPKey(), CheckCredential: check})
	_, err := c.NewServiceRequest(t.Context(), server.URL, "GET", "target-service", "api", "/items", nil)
	must(t, err)
	if checks.Load() < 4 {
		t.Fatal("missing discovery credential checks")
	}
}

func TestServiceHTTPAuthorityNative(t *testing.T) {
	e := dialEnv(t)
	leaf, err := x509.ParseCertificate(e.snapshot.Certificate.Certificate[0])
	must(t, err)
	grant, _, _ := bytes.Cut(e.snapshot.Credential, []byte("."))
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	var allowed atomic.Bool
	var discovery, dispatch atomic.Int32
	ended := make(chan struct{})
	server := serviceHTTPServer(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/outgate/discovery/services/target-service" {
			discovery.Add(1)
			verifyDiscoveryAuth(t, r)
			writeDiscovery(w, 1, "/api/v1")
			return
		}
		dispatch.Add(1)
		verifyHTTPCall(t, e, r)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, ": open\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(ended)
		panic(http.ErrAbortHandler)
	}))
	config := ServiceHTTPConfig{
		ServerRoots: e.config.ServerRoots, SigningKey: serviceHTTPKey(),
		GatewayCredential: &GatewayCredentialBinding{Origin: server.URL, Owner: "gateway-owner"},
		CheckCredential: func(context.Context, revocation.CredentialEntry) (time.Time, error) {
			return time.Now().Add(5 * time.Second), nil
		},
		CheckAuthority: func(_ context.Context, q ServiceHTTPAuthorityQuery) (ServiceHTTPAuthorityLease, error) {
			want := ServiceHTTPAuthorityQuery{
				Caller: e.config.Register.ServiceID, Instance: e.config.Register.InstanceID, Version: e.config.Register.Version,
				Target: "target-service", Origin: server.URL, GatewayOwner: "gateway-owner", Method: http.MethodGet,
				CertificateSPKI: hex.EncodeToString(spki[:]), CertificateSerial: leaf.SerialNumber.Text(16),
				GrantID: string(grant), CredentialGeneration: e.snapshot.Generation,
				Path: "/api/v1/feed", SigningKeyID: serviceHTTPKey().ID,
			}
			if q.Discovery {
				want.Discovery, want.Path, want.SigningKeyID = true, "/outgate/discovery/services/target-service", ""
			}
			if q != want {
				t.Error("unexpected authority query")
				return ServiceHTTPAuthorityLease{}, errors.New("unexpected authority query")
			}
			if !q.Discovery && !allowed.Load() {
				return ServiceHTTPAuthorityLease{}, errors.New("denied by authority")
			}
			return ServiceHTTPAuthorityLease{FreshUntil: time.Now().Add(4 * time.Second), HardUntil: leaf.NotAfter}, nil
		},
	}
	for _, remove := range []func(*ServiceHTTPConfig){
		func(cfg *ServiceHTTPConfig) { cfg.GatewayCredential = nil },
		func(cfg *ServiceHTTPConfig) { cfg.CheckCredential = nil },
	} {
		incomplete := config
		remove(&incomplete)
		if _, err := newServiceHTTP(&incomplete, &e.config); !errors.Is(err, &Error{Code: InvalidConfig}) {
			t.Fatal("accepted incomplete authority binding", err)
		}
	}
	c, _ := readyServiceHTTP(t, e, config)
	h, err := c.ServiceHTTPClient(server.URL)
	must(t, err)
	req, err := c.NewServiceRequest(t.Context(), server.URL, http.MethodGet, "target-service", "api", "/f%65ed?opaque=1", nil)
	must(t, err)
	if _, err = h.Do(req); !errors.Is(err, &Error{Code: SecurityFailure}) || discovery.Load() != 1 || dispatch.Load() != 0 {
		t.Fatal("authority denial did not stop business dispatch", err)
	}
	allowed.Store(true)
	resp, err := h.Do(req)
	must(t, err)
	defer resp.Body.Close()
	prefix := make([]byte, len(": open\n\n"))
	_, err = io.ReadFull(resp.Body, prefix)
	must(t, err)
	readDone := make(chan error, 1)
	go func() { _, readErr := io.Copy(io.Discard, resp.Body); readDone <- readErr }()
	allowed.Store(false)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("authority denial did not close the stream")
	}
	if await(t, readDone) == nil || dispatch.Load() != 1 {
		t.Fatal("stream ended cleanly or was retried")
	}
	if c.Status().State != sessionstate.Ready {
		t.Fatal("authority denial affected QUIC readiness")
	}
}

func TestServiceHTTPAuthorityLease(t *testing.T) {
	now := time.Now()
	good := ServiceHTTPAuthorityLease{FreshUntil: now.Add(4 * time.Second), HardUntil: now.Add(10 * time.Second)}
	for _, invalid := range []ServiceHTTPAuthorityLease{
		{}, {FreshUntil: good.FreshUntil}, {HardUntil: good.HardUntil},
		{FreshUntil: now.Add(time.Minute), HardUntil: good.HardUntil},
		{FreshUntil: good.FreshUntil, HardUntil: now.Add(-time.Second)},
	} {
		probe := serviceHTTPAuthorityProbe(func(context.Context, ServiceHTTPAuthorityQuery) (ServiceHTTPAuthorityLease, error) {
			return invalid, nil
		}, ServiceHTTPAuthorityQuery{})
		if _, err := probe(t.Context()); !errors.Is(err, &Error{Code: SecurityFailure}) {
			t.Fatal("invalid authority lease accepted", err)
		}
	}
	panics := serviceHTTPAuthorityProbe(func(context.Context, ServiceHTTPAuthorityQuery) (ServiceHTTPAuthorityLease, error) {
		panic("internal authority failure")
	}, ServiceHTTPAuthorityQuery{})
	if _, err := panics(t.Context()); !errors.Is(err, &Error{Code: SecurityFailure}) {
		t.Fatal("authority panic was not converted to a safe error", err)
	}
	result := good
	initialHard := now.Add(time.Second)
	result.HardUntil = initialHard
	probe := serviceHTTPAuthorityProbe(func(context.Context, ServiceHTTPAuthorityQuery) (ServiceHTTPAuthorityLease, error) {
		return result, nil
	}, ServiceHTTPAuthorityQuery{})
	for _, hard := range []time.Time{initialHard, good.HardUntil, initialHard.Add(-time.Millisecond), good.HardUntil} {
		result.HardUntil = hard
		initialHard = earlierDeadline(initialHard, hard)
		until, err := probe(t.Context())
		if err != nil || !until.Equal(initialHard) {
			t.Fatal("authority hard deadline widened", err)
		}
	}
}

func TestOutgoingCredentialRenewalHardBound(t *testing.T) {
	e := dialEnv(t)
	leaf, err := x509.ParseCertificate(e.snapshot.Certificate.Certificate[0])
	must(t, err)
	grant, _, _ := bytes.Cut(e.snapshot.Credential, []byte("."))
	initial := time.Now().Add(time.Second)
	hard := initial.Add(time.Second)
	var rounds atomic.Int32
	state, err := newServiceHTTP(&ServiceHTTPConfig{ServerRoots: e.config.ServerRoots, SigningKey: serviceHTTPKey(), CheckCredential: func(ctx context.Context, entry revocation.CredentialEntry) (time.Time, error) {
		if entry.Kind == "spki_sha256" {
			rounds.Add(1)
		}
		if rounds.Load() == 1 {
			return initial, nil
		}
		return time.Now().Add(5 * time.Second), nil
	}}, &e.config)
	must(t, err)
	// Isolate the lease controller from the independent call deadline timer.
	call, err := state.acquire(t.Context(), time.Time{}, 0, time.Time{})
	must(t, err)
	defer call.finish()
	must(t, call.bindCredentials(leaf, ServiceHTTPAuthorityQuery{GrantID: string(grant), Target: "target-service"}, hard))
	select {
	case <-call.ctx.Done():
		t.Fatal("failed to extend healthy snapshot")
	case <-time.After(time.Until(initial.Add(200 * time.Millisecond))):
	}
	if rounds.Load() < 2 || !call.local.controller.Valid() {
		t.Fatal("no successful renewal")
	}
	select {
	case <-call.ctx.Done():
	case <-time.After(time.Until(hard.Add(500 * time.Millisecond))):
		t.Fatal("extended original hard bound")
	}
}
