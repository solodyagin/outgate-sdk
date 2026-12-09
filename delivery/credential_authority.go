package delivery

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/solodyagin/outgate-sdk/revocation"
)

// CredentialAuthorityState is trusted coherent runtime evidence for an incoming
// gateway delivery. PeerOwner maps the verified transport certificate; SignerOwner
// owns the accepted gateway HMAC key. Neither owner is inferred from HTTP hints.
// Recipient fields must describe the exact accepted local registration. They do
// not prove that binding: Lookup must authenticate it independently.
type CredentialAuthorityState struct {
	PeerOwner, SignerOwner                                 string
	RecipientSPKI                                          [32]byte
	RecipientSerial, RecipientGrantID                      string
	RecipientCertificateExpiresAt, RecipientGrantExpiresAt time.Time
}

type credentialIdentity struct {
	peerOwner, signerOwner          string
	recipientSPKI                   [32]byte
	recipientSerial, recipientGrant string
}

// The fixed target list checks the actual incoming transport and signing leg,
// the verified forwarded caller grant, and the recipient's own registration.
// Original caller TLS credentials belong to the preceding gateway admission leg;
// they cannot be reconstructed from a forwarded request and are not invented here.
func credentialTargets(q AuthorityQuery, keyID string, state CredentialAuthorityState) ([7]revocation.CredentialEntry, credentialIdentity, error) {
	identity := credentialIdentity{state.PeerOwner, state.SignerOwner, state.RecipientSPKI, state.RecipientSerial, state.RecipientGrantID}
	targets := [7]revocation.CredentialEntry{
		{Kind: "spki_sha256", ServiceID: state.PeerOwner, Value: hex.EncodeToString(q.PeerSPKI[:])},
		{Kind: "certificate_serial", ServiceID: state.PeerOwner, Value: q.PeerCertificateSerial},
		{Kind: "hmac_key_id", ServiceID: state.SignerOwner, Value: keyID},
		{Kind: "grant_id", ServiceID: q.Binding.Caller, Value: q.Binding.GrantID},
		{Kind: "spki_sha256", ServiceID: q.Binding.Target, Value: hex.EncodeToString(state.RecipientSPKI[:])},
		{Kind: "certificate_serial", ServiceID: q.Binding.Target, Value: state.RecipientSerial},
		{Kind: "grant_id", ServiceID: q.Binding.Target, Value: state.RecipientGrantID},
	}
	if q.PeerSPKI == [32]byte{} || state.RecipientSPKI == [32]byte{} {
		return targets, identity, ErrUnavailable
	}
	for _, target := range targets {
		if target.Validate() != nil {
			return targets, identity, ErrUnavailable
		}
	}
	return targets, identity, nil
}

func checkCredentialTargets(ctx context.Context, check func(context.Context, revocation.CredentialEntry) (time.Time, error), targets [7]revocation.CredentialEntry, hard time.Time) (time.Time, error) {
	until := minTime(time.Now().Add(5*time.Second), hard)
	for _, target := range targets {
		if deliveryContextError(ctx) != nil || !time.Now().Before(until) {
			return time.Time{}, ErrUnavailable
		}
		bound, err := check(ctx, target)
		if err != nil {
			if errors.Is(err, revocation.ErrCredentialRevoked) || errors.Is(err, ErrForbidden) {
				return time.Time{}, ErrForbidden
			}
			return time.Time{}, ErrUnavailable
		}
		now := time.Now()
		if bound.IsZero() || !now.Before(bound) || bound.After(now.Add(5*time.Second)) {
			return time.Time{}, ErrUnavailable
		}
		until = minTime(until, bound)
	}
	if deliveryContextError(ctx) != nil || !time.Now().Before(until) {
		return time.Time{}, ErrUnavailable
	}
	return until, nil
}
