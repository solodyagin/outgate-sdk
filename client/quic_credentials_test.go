package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
)

func TestQUICCredentialBeforeRegister(t *testing.T) {
	for _, mode := range []string{"deny", "panic", "blocked"} {
		t.Run(mode, func(t *testing.T) {
			e := dialEnv(t)
			_, accepted := listen(t, e)
			caller := e.config.Register.ServiceID
			spki := func(der []byte) string {
				leaf, err := x509.ParseCertificate(der)
				must(t, err)
				hash := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
				return hex.EncodeToString(hash[:])
			}
			id, _, _ := bytes.Cut(grant(1), []byte("."))
			want := []revocation.CredentialEntry{
				{Kind: "spki_sha256", ServiceID: caller, Value: spki(e.snapshot.Certificate.Certificate[0])},
				{Kind: "certificate_serial", ServiceID: caller, Value: "3"},
				{Kind: "grant_id", ServiceID: caller, Value: string(id)},
				{Kind: "spki_sha256", ServiceID: "gateway", Value: spki(e.server.Certificate[0])},
				{Kind: "certificate_serial", ServiceID: "gateway", Value: "2"},
			}
			var calls atomic.Int32
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			e.config.CredentialRevocations = &QUICCredentialRevocations{GatewayOwner: "gateway", CheckCredential: func(ctx context.Context, entry revocation.CredentialEntry) (time.Time, error) {
				index := int(calls.Add(1)) - 1
				if index >= len(want) || entry != want[index] {
					t.Error("incorrect credential target")
					return time.Time{}, revocation.ErrUnavailable
				}
				if index == len(want)-1 {
					switch mode {
					case "panic":
						panic("private")
					case "blocked":
						<-release
					}
					return time.Time{}, revocation.ErrCredentialRevoked
				}
				return time.Now().Add(5 * time.Second), nil
			}}
			if _, err := NewQUICConnector(e.config); err == nil {
				t.Fatal("standalone connector accepted managed checks")
			}
			c, err := New(Config{QUIC: &e.config, Handler: http.NotFoundHandler()})
			must(t, err)
			e.config.CredentialRevocations.GatewayOwner = "mutated"
			if calls.Load() != 0 {
				t.Fatal("constructor started checks")
			}
			running := run(t, c, t.Context())
			g := await(t, accepted)
			if g.err == nil || g.register.ServiceID != "" || calls.Load() != 5 {
				t.Fatal("registration escaped", g.err, calls.Load())
			}
			if mode == "blocked" {
				select {
				case <-c.Done():
					t.Fatal("admission owner lost")
				default:
				}
			}
			unblock()
			var failure *Error
			if err = await(t, running); !errors.As(err, &failure) || failure.Code != SecurityFailure {
				t.Fatal(err)
			}
		})
	}
}

func TestQUICCredentialRenewal(t *testing.T) {
	for _, mode := range []string{"grant", "gateway", "blocked", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			e := dialEnv(t)
			_, accepted := listen(t, e)
			caller := e.config.Register.ServiceID
			cfg := revocation.CredentialSQLiteConfig{Path: filepath.Join(t.TempDir(), "credential.db"), ServiceID: caller, Owners: []string{caller, "gateway"}, Epoch: [32]byte{1}, Capacity: 16, MaxBatch: 16}
			must(t, revocation.InitializeCredentialSQLite(t.Context(), cfg))
			store, err := revocation.OpenCredentialSQLite(t.Context(), cfg)
			must(t, err)
			t.Cleanup(func() { must(t, store.Close()) })
			apply := func(cursor uint64, entries ...revocation.CredentialEntry) {
				now := time.Now().Truncate(time.Second)
				must(t, store.Apply(t.Context(), revocation.CredentialUpdate{Epoch: cfg.Epoch, Full: true, Cursor: cursor, ObservedAt: now, ValidUntil: now.Add(5 * time.Second), Entries: entries}))
			}
			apply(1)
			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			var rounds atomic.Int32
			e.config.CredentialRevocations = &QUICCredentialRevocations{GatewayOwner: "gateway", CheckCredential: func(ctx context.Context, entry revocation.CredentialEntry) (time.Time, error) {
				if entry.ServiceID == caller && entry.Kind == "spki_sha256" && rounds.Add(1) == 2 {
					close(entered)
					if mode == "blocked" {
						<-release
					}
				}
				return store.CheckCredentialFreshness(ctx, entry)
			}}
			c, err := New(Config{QUIC: &e.config, Handler: http.NotFoundHandler()})
			must(t, err)
			running := run(t, c, t.Context())
			g := await(t, accepted)
			must(t, g.err)
			receive(t, g.carrier, "status")
			must(t, c.WaitReady(t.Context()))
			await(t, entered)
			start := time.Now()
			switch mode {
			case "grant":
				id, _, _ := bytes.Cut(grant(1), []byte("."))
				apply(2, revocation.CredentialEntry{Kind: "grant_id", ServiceID: caller, Value: string(id)})
			case "gateway":
				apply(2, revocation.CredentialEntry{Kind: "service", ServiceID: "gateway"})
			case "unavailable":
				store.Invalidate()
			}
			await(t, g.carrier.Done())
			if time.Since(start) > 5*time.Second {
				t.Fatal("late native close")
			}
			if mode == "blocked" {
				select {
				case <-c.Done():
					t.Fatal("checker lost")
				default:
				}
			}
			unblock()
			var failure *Error
			if err = await(t, running); !errors.As(err, &failure) || failure.Code != SecurityFailure {
				t.Fatal(err)
			}
			select {
			case <-accepted:
				t.Fatal("unexpected reconnect")
			default:
			}
		})
	}
}

// The register ACK never arrives. Revocation must still terminate the physical
// connection before the register timeout and suppress any reconnect.
func TestQUICCredentialDuringRegistration(t *testing.T) {
	e := dialEnv(t)
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{e.server}, NextProtos: []string{v1.QUICALPN}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: e.config.ClientRoots,
	}, nil)
	must(t, err)
	defer listener.Close()
	e.config.Address = listener.Addr().String()
	var revoked atomic.Bool
	e.config.CredentialRevocations = &QUICCredentialRevocations{GatewayOwner: "gateway", CheckCredential: func(ctx context.Context, entry revocation.CredentialEntry) (time.Time, error) {
		if revoked.Load() {
			return time.Time{}, revocation.ErrCredentialRevoked
		}
		return time.Now().Add(5 * time.Second), nil
	}}
	c, err := New(Config{QUIC: &e.config, Handler: http.NotFoundHandler()})
	must(t, err)
	running := run(t, c, t.Context())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := listener.Accept(ctx)
	must(t, err)
	stream, err := conn.AcceptStream(ctx)
	must(t, err)
	if stream.StreamID() != 0 {
		t.Fatal("missing control stream")
	}
	revoked.Store(true)
	await(t, conn.Context().Done())
	var failure *Error
	if err = await(t, running); !errors.As(err, &failure) || failure.Code != SecurityFailure {
		t.Fatal(err)
	}
}

func TestQUICCredentialRotationJoinsOwner(t *testing.T) {
	e := dialEnv(t)
	_, accepted := listen(t, e)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var rounds, acquired atomic.Int32
	e.config.Credentials = func(context.Context) (CredentialSnapshot, error) {
		s := e.snapshot
		s.Generation = uint64(acquired.Add(1))
		s.Credential = grant(byte(s.Generation))
		return s, nil
	}
	e.config.CredentialRevocations = &QUICCredentialRevocations{GatewayOwner: "gateway", CheckCredential: func(ctx context.Context, entry revocation.CredentialEntry) (time.Time, error) {
		if entry.Kind == "grant_id" {
			generation := acquired.Load()
			id, _, _ := bytes.Cut(grant(byte(generation)), []byte("."))
			if entry.Value != string(id) {
				t.Error("wrong registration generation")
			}
			if rounds.Add(1) == 2 {
				close(entered)
				<-ctx.Done()
				<-release
			}
		}
		return time.Now().Add(5 * time.Second), nil
	}}
	c, err := New(Config{QUIC: &e.config, Handler: http.NotFoundHandler()})
	must(t, err)
	running := run(t, c, t.Context())
	first := await(t, accepted)
	must(t, first.err)
	receive(t, first.carrier, "status")
	await(t, entered)
	must(t, first.carrier.Send(t.Context(), v1.Reconnect{Type: "reconnect", CommandID: 1, DeadlineMS: 2000, Code: "credential_rotation", Extensions: v1.QUICQuiescentFenceExtensions(0)}))
	u := receive(t, first.carrier, "unregister").(v1.Unregister)
	must(t, first.carrier.Send(t.Context(), v1.UnregisterAck{Type: "unregister_ack", CommandID: u.CommandID}))
	await(t, first.carrier.Done())
	if acquired.Load() != 1 {
		t.Fatal("replacement before checker cleanup")
	}
	unblock()
	second := await(t, accepted)
	must(t, second.err)
	receive(t, second.carrier, "status")
	if acquired.Load() != 2 || rounds.Load() < 3 {
		t.Fatal("missing new grant checks")
	}
	closed := make(chan error, 1)
	go func() { closed <- c.Close(t.Context()) }()
	acknowledgeDrain(t, second.carrier)
	must(t, await(t, closed))
	must(t, await(t, running))
}
