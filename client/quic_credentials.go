package client

import (
	"bytes"
	"context"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/solodyagin/outgate-sdk/internal/lease"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate-sdk/transport/quiccontrol"
)

// QUICCredentialRevocations maps the configured, verified gateway to its
// trusted owner. Bind CheckCredential to CredentialSQLite.CheckCredentialFreshness.
type QUICCredentialRevocations struct {
	GatewayOwner    string
	CheckCredential func(context.Context, revocation.CredentialEntry) (time.Time, error)
}

// Run alone owns guard replacement. Always join before reconnect or Done.
func (q *quicRenewal) stopGuard() {
	if q != nil && q.guard != nil {
		q.guard.Close()
		q.guard = nil
	}
}

func (q *quicRenewal) watchRegistration(parent context.Context, conn *quic.Conn, binding QUICCredentialRevocations, snapshot CredentialSnapshot, service string, hard time.Time) (time.Time, error) {
	denied := &Error{Code: SecurityFailure}
	local, err := certificateTargets(service, snapshot.Certificate.Leaf)
	if err != nil {
		return time.Time{}, err
	}
	gateway, expiry, err := gatewayTargets(conn.ConnectionState().TLS, binding.GatewayOwner)
	if err != nil {
		return time.Time{}, err
	}
	hard = earlierDeadline(hard, expiry)
	id, _, ok := bytes.Cut(snapshot.Credential, []byte("."))
	if !ok || q.revoke == nil || q.guard != nil {
		return time.Time{}, denied
	}
	targets := append(local, revocation.CredentialEntry{ServiceID: service, Kind: "grant_id", Value: string(id)})
	targets = append(targets, gateway...)
	probe, err := credentialProbe(binding.CheckCredential, targets, hard)
	if err != nil {
		return time.Time{}, err
	}
	// No stream 0 or opaque credential before the first successful check.
	// A stalled store retains the sole Run owner but cannot hold the socket open.
	limit := earlierDeadline(hard, time.Now().Add(2*time.Second))
	ctx, cancel := context.WithDeadline(parent, limit)
	defer cancel()
	abort := func() { _ = conn.CloseWithError(quiccontrol.CodeCredentialRevoked, "credential_revoked") }
	stop := context.AfterFunc(ctx, abort)
	initial, err := probe(ctx)
	if !stop() || err != nil || ctx.Err() != nil || !time.Now().Before(limit) || !time.Now().Before(initial) {
		return time.Time{}, denied
	}
	// The connect attempt context ends immediately after ACK. Run instead owns
	// this lease through registration, serving, drain and physical cleanup.
	q.guard = lease.Start(context.Background(), time.Second, 2*time.Second, denied, initial, hard, func(cause error) {
		if cause != nil {
			q.revoke()
			abort()
		}
	}, probe)
	if !q.guard.Valid() {
		return time.Time{}, denied
	}
	return hard, nil
}
