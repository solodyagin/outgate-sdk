package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"time"

	"github.com/solodyagin/outgate-sdk/internal/lease"
	"github.com/solodyagin/outgate-sdk/revocation"
)

type credentialGuard struct {
	controller *lease.Controller
	done       <-chan struct{}
}

func (guard *credentialGuard) wait() {
	if guard.done != nil {
		<-guard.done
	}
}

func certificateTargets(owner string, leaf *x509.Certificate) ([]revocation.CredentialEntry, error) {
	if leaf == nil || len(leaf.RawSubjectPublicKeyInfo) == 0 || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() > 1024 || leaf.NotAfter.IsZero() {
		return nil, &Error{Code: SecurityFailure}
	}
	hash := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return []revocation.CredentialEntry{
		{ServiceID: owner, Kind: "spki_sha256", Value: hex.EncodeToString(hash[:])},
		{ServiceID: owner, Kind: "certificate_serial", Value: leaf.SerialNumber.Text(16)},
	}, nil
}

// Capture only public identifiers of the accepted generation.
func (call *serviceHTTPCall) bindCredentials(leaf *x509.Certificate, query ServiceHTTPAuthorityQuery, hard time.Time) error {
	owner := call.owner
	caller := owner.caller
	targets, err := certificateTargets(caller, leaf)
	if err != nil {
		return err
	}
	targets = append(targets,
		revocation.CredentialEntry{ServiceID: caller, Kind: "grant_id", Value: query.GrantID},
		revocation.CredentialEntry{ServiceID: query.Target, Kind: "service"},
	)
	if !query.Discovery {
		targets = append(targets, revocation.CredentialEntry{ServiceID: caller, Kind: "hmac_key_id", Value: call.owner.config.SigningKey.ID})
	}
	var check func(context.Context) (time.Time, error)
	if owner.config.CheckAuthority != nil {
		query.Caller, query.Instance, query.Version = caller, owner.instance, owner.version
		query.Origin, query.GatewayOwner = owner.config.GatewayCredential.Origin, owner.config.GatewayCredential.Owner
		query.CertificateSPKI, query.CertificateSerial = targets[0].Value, targets[1].Value
		if !query.Discovery {
			query.SigningKeyID = owner.config.SigningKey.ID
		}
		check = serviceHTTPAuthorityProbe(owner.config.CheckAuthority, query)
	}
	return call.local.start(call, targets, hard, leaf.NotAfter, check)
}

// VerifyConnection runs after normal TLS verification and before HTTP writes.
// The dial goroutine may arrive after caller cancellation. Never attach a new
// checker to a released reservation, even if the transport attempts a redial.
func (call *serviceHTTPCall) verifyGateway(state tls.ConnectionState, owner string, hard time.Time) error {
	denied := &Error{Code: SecurityFailure}
	if call.local.controller == nil {
		return denied
	}
	targets, expiry, err := gatewayTargets(state, owner)
	if err != nil {
		return err
	}
	call.peerMu.Lock()
	if call.ctx.Err() != nil || call.peerBound != nil {
		call.peerMu.Unlock()
		return denied
	}
	call.peerBound = make(chan struct{})
	defer close(call.peerBound)
	call.peerMu.Unlock()
	if err := call.peer.start(call, targets, hard, expiry, nil); err != nil {
		return err
	}
	if !call.live() || !call.peer.controller.Valid() {
		return denied
	}
	return nil
}

func (guard *credentialGuard) start(call *serviceHTTPCall, targets []revocation.CredentialEntry, hard, expiry time.Time, authority func(context.Context) (time.Time, error)) error {
	denied := &Error{Code: SecurityFailure}
	if hard.IsZero() {
		return denied
	}
	hard = earlierDeadline(hard, expiry)
	credentials, err := credentialProbe(call.owner.config.CheckCredential, targets, hard)
	if err != nil {
		return err
	}
	probe := credentials
	if authority != nil {
		probe = func(ctx context.Context) (time.Time, error) {
			fresh, err := credentials(ctx)
			if err != nil || ctx.Err() != nil || !time.Now().Before(fresh) {
				return time.Time{}, denied
			}
			until, err := authority(ctx)
			if err != nil {
				return time.Time{}, denied
			}
			return earlierDeadline(fresh, until), nil
		}
	}
	deadline := earlierDeadline(hard, time.Now().Add(2*time.Second))
	ctx, cancel := context.WithDeadline(call.ctx, deadline)
	defer cancel()
	// The caller can leave on timeout even if the store is still cleaning up.
	// finish keeps this admission charged until the checker actually exits.
	done := make(chan struct{})
	guard.done = done
	var initial time.Time
	go func() {
		defer close(done)
		initial, err = probe(ctx)
	}()
	select {
	case <-ctx.Done():
		return denied
	case <-done:
	}
	if err != nil || ctx.Err() != nil || !time.Now().Before(deadline) || !time.Now().Before(initial) {
		return denied
	}
	guard.controller = lease.Start(call.ctx, time.Second, 2*time.Second, denied, initial, hard, func(error) { call.cancel() }, probe)
	guard.done = guard.controller.Done()
	return nil
}

// The guard calls this probe serially for one exchange, beginning at admission.
func serviceHTTPAuthorityProbe(check func(context.Context, ServiceHTTPAuthorityQuery) (ServiceHTTPAuthorityLease, error), query ServiceHTTPAuthorityQuery) func(context.Context) (time.Time, error) {
	denied := &Error{Code: SecurityFailure}
	var hard time.Time
	return func(ctx context.Context) (until time.Time, err error) {
		defer func() {
			if recover() != nil {
				until, err = time.Time{}, denied
			}
		}()
		result, err := check(ctx, query)
		now := time.Now()
		if err != nil || ctx.Err() != nil || !now.Before(result.HardUntil) || !now.Before(result.FreshUntil) || result.FreshUntil.After(now.Add(5*time.Second)) {
			return time.Time{}, denied
		}
		hard = earlierDeadline(hard, result.HardUntil)
		if !now.Before(hard) {
			return time.Time{}, denied
		}
		return earlierDeadline(hard, result.FreshUntil), nil
	}
}

func credentialProbe(check func(context.Context, revocation.CredentialEntry) (time.Time, error), targets []revocation.CredentialEntry, hard time.Time) (func(context.Context) (time.Time, error), error) {
	denied := &Error{Code: SecurityFailure}
	for _, entry := range targets {
		if entry.Validate() != nil {
			return nil, denied
		}
	}
	probe := func(ctx context.Context) (until time.Time, err error) {
		defer func() {
			if recover() != nil {
				until, err = time.Time{}, denied
			}
		}()
		until = earlierDeadline(hard, time.Now().Add(5*time.Second))
		for _, entry := range targets {
			if ctx.Err() != nil || !time.Now().Before(until) {
				return time.Time{}, denied
			}
			bound, err := check(ctx, entry)
			now := time.Now()
			if err != nil || !now.Before(bound) || bound.After(now.Add(5*time.Second)) {
				return time.Time{}, denied
			}
			until = earlierDeadline(until, bound)
		}
		return until, nil
	}
	return probe, nil
}

func gatewayTargets(state tls.ConnectionState, owner string) ([]revocation.CredentialEntry, time.Time, error) {
	denied := &Error{Code: SecurityFailure}
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil, time.Time{}, denied
	}
	chain := state.VerifiedChains[0]
	targets, err := certificateTargets(owner, chain[0])
	if err != nil {
		return nil, time.Time{}, err
	}
	expiry := chain[0].NotAfter
	for _, cert := range chain[1:] {
		if cert == nil || cert.NotAfter.IsZero() {
			return nil, time.Time{}, denied
		}
		expiry = earlierDeadline(expiry, cert.NotAfter)
	}
	return targets, expiry, nil
}
