package revocation

import (
	"context"
	"encoding/hex"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

// Only the two owned store profiles implement this internal boundary. Claim and
// release methods require the store gate. Network/Run/Shutdown ownership is shared;
// wire decoding and transactional Apply remain specific to each profile.
type synchronizerStore interface {
	lock(context.Context) error
	unlock()
	filesOK() bool
	Position(context.Context) (Position, error)
	invalidate()
	syncGeneration() uint64
	syncProfile() (service, scope string, maxInterval time.Duration)
	syncOwnerGet() *Synchronizer
	syncOwnerSet(*Synchronizer)
	syncApply(context.Context, []byte, Position, *Synchronizer, uint64) error
}

func (s *SQLite) syncGeneration() uint64 { return s.invalidations.Load() }
func (s *SQLite) syncProfile() (string, string, time.Duration) {
	return s.config.ServiceID, "user", 15 * time.Second
}
func (s *SQLite) syncOwnerGet() *Synchronizer      { return s.syncOwner }
func (s *SQLite) syncOwnerSet(owner *Synchronizer) { s.syncOwner = owner }
func (s *SQLite) syncApply(ctx context.Context, data []byte, position Position, owner *Synchronizer, generation uint64) error {
	decoded, err := v1.DecodeUserRevocationsResponse(data)
	if err != nil || decoded.ServiceID != s.config.ServiceID || decoded.Scope != "user" || decoded.Epoch != hex.EncodeToString(position.Epoch[:]) || decoded.Gap || decoded.Full != position.FullRequired || !decoded.Full && uint64(decoded.BaseCursor) != position.Cursor {
		return ErrUnavailable
	}
	u := Update{Epoch: position.Epoch, Full: decoded.Full, BaseCursor: uint64(decoded.BaseCursor), Cursor: uint64(decoded.Cursor), ObservedAt: time.Unix(int64(decoded.ObservedAt), 0).UTC(), ValidUntil: time.Unix(int64(decoded.ValidUntil), 0).UTC()}
	for _, e := range decoded.Entries {
		u.Entries = append(u.Entries, Entry{Kind: e.Kind, Issuer: e.Issuer, Value: e.Value, ExpiresAt: time.Unix(int64(e.ExpiresAt), 0).UTC()})
	}
	return s.apply(ctx, u, owner, generation)
}

func (s *CredentialSQLite) invalidate()            { s.Invalidate() }
func (s *CredentialSQLite) syncGeneration() uint64 { return s.invalidations.Load() }
func (s *CredentialSQLite) syncProfile() (string, string, time.Duration) {
	return s.config.ServiceID, "credential", 2 * time.Second
}
func (s *CredentialSQLite) syncOwnerGet() *Synchronizer      { return s.syncOwner }
func (s *CredentialSQLite) syncOwnerSet(owner *Synchronizer) { s.syncOwner = owner }
func (s *CredentialSQLite) syncApply(ctx context.Context, data []byte, position Position, owner *Synchronizer, generation uint64) error {
	decoded, err := v1.DecodeCredentialRevocationsResponse(data)
	if err != nil || decoded.ServiceID != s.config.ServiceID || decoded.Scope != "credential" || decoded.Epoch != hex.EncodeToString(position.Epoch[:]) || decoded.Gap || decoded.Full != position.FullRequired || !decoded.Full && uint64(decoded.BaseCursor) != position.Cursor {
		return ErrUnavailable
	}
	u := CredentialUpdate{Epoch: position.Epoch, Full: decoded.Full, BaseCursor: uint64(decoded.BaseCursor), Cursor: uint64(decoded.Cursor), ObservedAt: time.Unix(int64(decoded.ObservedAt), 0).UTC(), ValidUntil: time.Unix(int64(decoded.ValidUntil), 0).UTC(), Entries: decoded.Entries}
	return s.apply(ctx, u, owner, generation)
}
