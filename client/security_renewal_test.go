package client

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-sdk/transport/quiccontrol"
	"github.com/solodyagin/outgate-sdk/transport/quicsession"
)

func TestSecurityRenewalDuringDrainKeepsOriginalDeadline(t *testing.T) {
	s, g := pair(t, 1)
	c, err := New(config(func(context.Context) (*quiccontrol.Carrier, quicsession.Options, error) {
		return s, quicsession.Options{SecurityReady: true}, nil
	}))
	must(t, err)
	defer c.Revoke()
	running := run(t, c, t.Context())
	must(t, c.WaitReady(t.Context()))

	initial := time.Now().Add(500 * time.Millisecond)
	must(t, c.BeginSecurityRenewal()(true, initial))
	c.requestClose(time.Now().Add(1200 * time.Millisecond))
	receive(t, g, "drain")
	must(t, c.BeginSecurityRenewal()(true, time.Now().Add(4*time.Second)))
	if status := c.Status(); !status.Connected || status.State != sessionstate.Draining {
		t.Fatal("renewal reopened or disconnected the draining session", status)
	}
	select {
	case <-g.Done():
		t.Fatal("old security lease closed the draining carrier")
	case <-time.After(time.Until(initial.Add(100 * time.Millisecond))):
	}
	await(t, g.Done())
	if err := await(t, running); !errors.Is(err, &Error{Code: ShutdownTimeout}) {
		t.Fatal("renewal changed the drain deadline", err)
	}
	if err := c.BeginSecurityRenewal()(true, time.Now().Add(time.Second)); !errors.Is(err, ErrClientClosed) {
		t.Fatal("renewal reached a closed session", err)
	}
}

func TestSecurityRenewalBoundToSession(t *testing.T) {
	e := dialEnv(t)
	_, accepted := listen(t, e)
	c, err := New(Config{QUIC: &e.config, Handler: http.NotFoundHandler()})
	must(t, err)
	defer c.Revoke()
	before := c.BeginSecurityRenewal()
	done := run(t, c, t.Context())
	first := await(t, accepted)
	must(t, first.err)
	receive(t, first.carrier, "status")
	must(t, c.WaitReady(t.Context()))
	stale := func(apply func(bool, time.Time) error) {
		t.Helper()
		if err := apply(true, time.Time{}); !errors.Is(err, ErrClientNotReady) {
			t.Fatal("stale observation reached session", err)
		}
	}
	stale(before)
	older := c.BeginSecurityRenewal()
	current := c.BeginSecurityRenewal()
	stale(older)
	must(t, current(true, time.Now().Add(5*time.Second)))
	stale(current)
	superseded := c.BeginSecurityRenewal()
	must(t, c.SetSecurity(true, time.Now().Add(5*time.Second)))
	stale(superseded)
	prior := c.BeginSecurityRenewal()
	must(t, first.carrier.Send(t.Context(), v1.Reconnect{Type: "reconnect", CommandID: 1, DeadlineMS: 2000, Code: "credential_rotation", Extensions: v1.QUICQuiescentFenceExtensions(0)}))
	u := receive(t, first.carrier, "unregister").(v1.Unregister)
	must(t, first.carrier.Send(t.Context(), v1.UnregisterAck{Type: "unregister_ack", CommandID: u.CommandID}))
	second := await(t, accepted)
	must(t, second.err)
	receive(t, second.carrier, "status")
	must(t, c.WaitReady(t.Context()))
	stale(prior)
	if err = c.BeginSecurityRenewal()(true, time.Now().Add(6*time.Second)); err == nil {
		t.Fatal("overlong lease accepted")
	}
	await(t, second.carrier.Done())
	await(t, done)
}

func TestSecurityRenewalNativeStream(t *testing.T) {
	for _, mode := range []string{"expiry", "hard", "closed-gate"} {
		t.Run(mode, func(t *testing.T) {
			e := dialEnv(t)
			ended := make(chan struct{})
			server := serviceHTTPServer(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				close(ended)
			}))
			c, pair := readyServiceHTTP(t, e, ServiceHTTPConfig{ServerRoots: e.config.ServerRoots, SigningKey: serviceHTTPKey()})
			h, err := c.ServiceHTTPClient(server.URL)
			must(t, err)
			initial := time.Now().Add(time.Second)
			hard := initial.Add(500 * time.Millisecond)
			if mode == "hard" {
				must(t, c.SetSecurity(true, hard))
			}
			must(t, c.BeginSecurityRenewal()(true, initial))
			resp, err := h.Do(httpRequest(t, "GET", server.URL+"/", nil))
			must(t, err)
			defer resp.Body.Close()
			next := initial.Add(500 * time.Millisecond)
			if mode != "expiry" {
				next = time.Now().Add(5 * time.Second)
			}
			must(t, c.BeginSecurityRenewal()(true, next))
			select {
			case <-ended:
				t.Fatal("healthy renewal failed to keep stream")
			case <-pair.g.carrier.Done():
				t.Fatal("healthy renewal lost transport")
			case <-time.After(time.Until(initial.Add(150 * time.Millisecond))):
			}
			if mode == "closed-gate" {
				must(t, c.BeginSecurityRenewal()(false, time.Now().Add(5*time.Second)))
			}
			select {
			case <-ended:
			case <-time.After(time.Second):
				t.Fatal("security bound lost")
			}
			if mode != "closed-gate" {
				await(t, pair.g.carrier.Done())
				if err := c.BeginSecurityRenewal()(true, time.Now().Add(time.Second)); err == nil {
					t.Fatal("revived expired session")
				}
			}
		})
	}
}

func TestHTTPRenewalDoesNotReviveOrCrossEpoch(t *testing.T) {
	e := dialEnv(t)
	state, err := newServiceHTTP(&ServiceHTTPConfig{ServerRoots: e.config.ServerRoots, SigningKey: serviceHTTPKey()}, &e.config)
	must(t, err)
	until := time.Now().Add(300 * time.Millisecond)
	old, err := state.acquire(t.Context(), time.Time{}, 1, until)
	must(t, err)
	defer old.finish()
	active, err := state.acquire(t.Context(), time.Time{}, 2, until)
	must(t, err)
	defer active.finish()
	state.renewSecurity(2, true, time.Now().Add(2*time.Second))
	await(t, old.ctx.Done())
	if active.ctx.Err() != nil {
		t.Fatal("current generation expired")
	}
	state.mu.Lock()
	active.freshness = time.Now().Add(-time.Second)
	state.mu.Unlock()
	state.renewSecurity(2, true, time.Now().Add(3*time.Second))
	if active.ctx.Err() == nil {
		t.Fatal("revived expired lease before timer callback")
	}
}
