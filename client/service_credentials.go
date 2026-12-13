package client

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"time"

	"github.com/solodyagin/outgate-sdk/internal/lease"
	"github.com/solodyagin/outgate-sdk/revocation"
)

// Capture only public identifiers of the accepted generation. Never follow
// rotations during a stream or infer a gateway certificate owner from Host.
func (call *serviceHTTPCall) bindCredentials(leaf *x509.Certificate, grant, target string, discovery bool, hard time.Time) error {
	denied := &Error{Code: SecurityFailure}
	if leaf == nil || len(leaf.RawSubjectPublicKeyInfo) == 0 || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() > 1024 || hard.IsZero() || leaf.NotAfter.IsZero() {
		return denied
	}
	hard = earlierDeadline(hard, leaf.NotAfter)
	caller := call.owner.caller
	hash := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	targets := []revocation.CredentialEntry{
		{ServiceID: caller, Kind: "spki_sha256", Value: hex.EncodeToString(hash[:])},
		{ServiceID: caller, Kind: "certificate_serial", Value: leaf.SerialNumber.Text(16)},
		{ServiceID: caller, Kind: "grant_id", Value: grant},
		{ServiceID: target, Kind: "service"},
	}
	if !discovery {
		targets = append(targets, revocation.CredentialEntry{ServiceID: caller, Kind: "hmac_key_id", Value: call.owner.config.SigningKey.ID})
	}
	for _, entry := range targets {
		if entry.Validate() != nil {
			return denied
		}
	}
	check := call.owner.config.CheckCredential
	probe := func(ctx context.Context) (time.Time, error) {
		until := earlierDeadline(hard, time.Now().Add(5*time.Second))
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
	deadline := earlierDeadline(hard, time.Now().Add(2*time.Second))
	ctx, cancel := context.WithDeadline(call.ctx, deadline)
	defer cancel()
	// The caller can leave on timeout even if the store is still cleaning up.
	// finish keeps this admission charged until the checker actually exits.
	done := make(chan struct{})
	call.checkerDone = done
	var initial time.Time
	var err error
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
	call.credentials = lease.Start(call.ctx, time.Second, 2*time.Second, denied, initial, hard, func(error) { call.cancel() }, probe)
	call.checkerDone = call.credentials.Done()
	return nil
}
