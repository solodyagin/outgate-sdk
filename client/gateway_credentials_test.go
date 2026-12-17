package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/revocation"
)

func TestGatewayCredentialBinding(t *testing.T) {
	e := dialEnv(t)
	check := func(context.Context, revocation.CredentialEntry) (time.Time, error) {
		return time.Now().Add(time.Second), nil
	}
	for _, binding := range []GatewayCredentialBinding{
		{Owner: "gateway"}, {Origin: "https://example.org"}, {Origin: "https://example.org", Owner: "bad owner"},
		{Origin: "http://example.org", Owner: "gateway"}, {Origin: "https://example.org/path", Owner: "gateway"},
		{Origin: "https://user@example.org", Owner: "gateway"}, {Origin: "https://example.org?x", Owner: "gateway"},
	} {
		if _, err := newServiceHTTP(&ServiceHTTPConfig{ServerRoots: e.config.ServerRoots, SigningKey: serviceHTTPKey(), CheckCredential: check, GatewayCredential: &binding}, &e.config); err == nil {
			t.Fatal("invalid binding accepted")
		}
	}
	binding := &GatewayCredentialBinding{Origin: "https://EXAMPLE.org:443/", Owner: "gateway"}
	config := ServiceHTTPConfig{ServerRoots: e.config.ServerRoots, SigningKey: serviceHTTPKey(), GatewayCredential: binding}
	if _, err := newServiceHTTP(&config, &e.config); err == nil {
		t.Fatal("missing checker")
	}
	config.CheckCredential = check
	e.config.Development = true
	if _, err := newServiceHTTP(&config, &e.config); err == nil {
		t.Fatal("development binding")
	}
	e.config.Development = false
	c, _ := readyServiceHTTP(t, e, config)
	binding.Origin = "https://other.example.org"
	if _, err := c.ServiceHTTPClient("https://example.org"); err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"https://other.example.org", "https://example.org:9443"} {
		if _, err := c.ServiceHTTPClient(origin); err == nil {
			t.Fatal("unbound origin")
		}
	}
}

func TestGatewayCredentialBeforeHTTP(t *testing.T) {
	for _, mode := range []string{"spki", "serial", "discovery", "wrong-root", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			e := dialEnv(t)
			var dispatched, checked atomic.Int32
			server := serviceHTTPServer(t, e, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { dispatched.Add(1) }))
			leaf, err := x509.ParseCertificate(e.server.Certificate[0])
			must(t, err)
			hash := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			check := func(ctx context.Context, entry revocation.CredentialEntry) (time.Time, error) {
				if entry.ServiceID == "gateway-owner" {
					checked.Add(1)
					if entry.Kind == "spki_sha256" {
						if entry.Value != hex.EncodeToString(hash[:]) {
							t.Error("wrong gateway SPKI")
						}
						if mode == "cancel" {
							close(entered)
							<-release
						}
						if mode == "spki" {
							return time.Time{}, revocation.ErrCredentialRevoked
						}
					} else {
						if entry.Kind != "certificate_serial" || entry.Value != "2" {
							t.Error("wrong gateway serial")
						}
						return time.Time{}, revocation.ErrCredentialRevoked
					}
				}
				return time.Now().Add(5 * time.Second), nil
			}
			roots := e.config.ServerRoots
			if mode == "wrong-root" {
				roots = dialEnv(t).config.ServerRoots
			}
			binding := &GatewayCredentialBinding{Origin: server.URL, Owner: "gateway-owner"}
			c, _ := readyServiceHTTP(t, e, ServiceHTTPConfig{SigningKey: serviceHTTPKey(), ServerRoots: roots, GatewayCredential: binding, CheckCredential: check, MaxConcurrent: 1})
			binding.Owner = "changed-owner"
			h, err := c.ServiceHTTPClient(server.URL)
			must(t, err)
			body := &unreadDiscoveryBody{}
			req := httpRequest(t, "POST", server.URL+"/", body)
			switch mode {
			case "discovery":
				_, err = c.NewServiceRequest(t.Context(), server.URL, "GET", "target-service", "api", "/items", nil)
			case "cancel":
				ctx, cancel := context.WithCancel(req.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { _, err := h.Do(req.WithContext(ctx)); done <- err }()
				await(t, entered)
				cancel()
				if await(t, done) == nil {
					t.Fatal("canceled peer accepted")
				}
				_, err = h.Do(httpRequest(t, "GET", server.URL+"/", nil))
				var failure *Error
				if !errors.As(err, &failure) || failure.Code != CallQuotaExceeded {
					t.Fatal("lost peer owner", err)
				}
			default:
				_, err = h.Do(req)
				var failure *Error
				if !errors.As(err, &failure) || failure.Code != SecurityFailure {
					t.Fatal("wrong TLS failure", err)
				}
			}
			want := int32(2)
			if mode == "wrong-root" {
				want = 0
			} else if mode == "spki" || mode == "cancel" {
				want = 1
			}
			if err == nil || checked.Load() != want || dispatched.Load() != 0 || body.reads.Load() != 0 {
				t.Fatal("unexpected peer admission", err, checked.Load(), dispatched.Load(), body.reads.Load())
			}
		})
	}
}

func TestGatewayCredentialChainExpiry(t *testing.T) {
	e := dialEnv(t)
	local, err := x509.ParseCertificate(e.snapshot.Certificate.Certificate[0])
	must(t, err)
	server, err := x509.ParseCertificate(e.server.Certificate[0])
	must(t, err)
	root := *e.root
	var checks atomic.Int32
	check := func(_ context.Context, entry revocation.CredentialEntry) (time.Time, error) {
		if entry.ServiceID == "gateway-owner" {
			checks.Add(1)
		}
		return time.Now().Add(5 * time.Second), nil
	}
	state, err := newServiceHTTP(&ServiceHTTPConfig{ServerRoots: e.config.ServerRoots, SigningKey: serviceHTTPKey(), CheckCredential: check}, &e.config)
	must(t, err)
	hard := time.Now().Add(time.Minute)
	call, err := state.acquire(t.Context(), hard, 0, time.Time{})
	must(t, err)
	defer call.finish()
	must(t, call.bindCredentials(local, ServiceHTTPAuthorityQuery{GrantID: "AAAAAAAAAAAAAAAAAAAAAA", Target: "target-service"}, hard))
	if err := call.verifyGateway(tls.ConnectionState{PeerCertificates: []*x509.Certificate{server}}, "gateway-owner", hard); err == nil || checks.Load() != 0 {
		t.Fatal("unverified leaf used")
	}
	root.NotAfter = time.Now().Add(time.Second)
	peer := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{server, &root}}}
	must(t, call.verifyGateway(peer, "gateway-owner", hard))
	if err := call.verifyGateway(peer, "gateway-owner", hard); err == nil {
		t.Fatal("second peer attached")
	}
	select {
	case <-call.ctx.Done():
		if checks.Load() < 4 || time.Now().Before(root.NotAfter.Add(-100*time.Millisecond)) {
			t.Fatal("premature expiry or no renewal")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("chain deadline extended")
	}
}
