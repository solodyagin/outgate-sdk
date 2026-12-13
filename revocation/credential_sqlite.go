package revocation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

var ErrCredentialRevoked = errors.New("outgate: credential revoked")

// CredentialSQLiteConfig provisions a separate credential database. Owners is
// the complete trusted owner filter (including ServiceID), never network input.
// Config drift requires explicit maintenance; Open cannot change this filter.
type CredentialSQLiteConfig struct {
	Path, ServiceID    string
	Epoch              [32]byte
	Owners             []string
	Capacity, MaxBatch int
}

// CredentialEntry identifies a permanent public credential tombstone. No secrets
// or expiries belong here. Callers must keep inputs immutable during operations.
type CredentialEntry = v1.CredentialRevocationEntry

// CredentialUpdate is trusted local input, not an authenticated wire response.
// The producer must prove exact recipient/filter, authority and completeness.
// Full merges permanent tombstones; omission never un-revokes a credential.
type CredentialUpdate struct {
	Epoch                  [32]byte
	BaseCursor, Cursor     uint64
	Full, Gap              bool
	ObservedAt, ValidUntil time.Time
	Entries                []CredentialEntry
}

// CredentialSQLite grants only a bounded revocation-check lease. It supplies no
// TLS/grant/policy/signature/key-health/replay authority or runtime cancellation.
type CredentialSQLite struct {
	db                        *sql.DB
	config                    CredentialSQLiteConfig
	hash                      [32]byte
	files                     [3]os.FileInfo
	gate                      chan struct{}
	closed, broken, needsFull bool
	until                     time.Time
	clock                     func() time.Time
	invalidations             atomic.Uint64
	validatedGeneration       uint64
	syncOwner                 *Synchronizer
}

const credentialSchema = `
CREATE TABLE credential_metadata(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL CHECK(version=1),service TEXT NOT NULL CHECK(length(CAST(service AS BLOB)) BETWEEN 1 AND 64),epoch BLOB NOT NULL CHECK(length(epoch)=32),config_hash BLOB NOT NULL CHECK(length(config_hash)=32),cursor TEXT NOT NULL CHECK(length(CAST(cursor AS BLOB)) BETWEEN 1 AND 20),clock_ns INTEGER NOT NULL CHECK(clock_ns>=0),observed_ns INTEGER NOT NULL CHECK(observed_ns>=0)) STRICT;
CREATE TABLE credential_revoked(kind TEXT NOT NULL CHECK(kind IN ('service','spki_sha256','certificate_serial','grant_id','hmac_key_id')),service TEXT NOT NULL CHECK(length(CAST(service AS BLOB)) BETWEEN 1 AND 64),value TEXT NOT NULL CHECK(length(CAST(value AS BLOB))<=256),PRIMARY KEY(kind,service,value)) STRICT;
`

func normalizeCredential(c CredentialSQLiteConfig) (CredentialSQLiteConfig, [32]byte, error) {
	var zero [32]byte
	common, err := normalize(SQLiteConfig{Path: c.Path, ServiceID: c.ServiceID, Epoch: c.Epoch, Capacity: c.Capacity, MaxBatch: c.MaxBatch})
	if err != nil || !syncID(c.ServiceID, 64) || len(c.Owners) < 1 || len(c.Owners) > 64 {
		return c, zero, ErrConfig
	}
	c.Path = common.Path
	c.Owners = slices.Clone(c.Owners)
	slices.Sort(c.Owners)
	for n, owner := range c.Owners {
		if !syncID(owner, 64) || n > 0 && owner == c.Owners[n-1] {
			return c, zero, ErrConfig
		}
	}
	if !slices.Contains(c.Owners, c.ServiceID) {
		return c, zero, ErrConfig
	}
	h := sha256.New()
	// Identifiers cannot contain NUL; separators make this immutable manifest unambiguous.
	for _, part := range append([]string{c.ServiceID, strconv.Itoa(c.Capacity), strconv.Itoa(c.MaxBatch)}, c.Owners...) {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	var hash [32]byte
	copy(hash[:], h.Sum(nil))
	return c, hash, nil
}

// InitializeCredentialSQLite provisions only a new dedicated file. It never
// migrates a user store, repairs missing history or replaces existing files.
func InitializeCredentialSQLite(ctx context.Context, c CredentialSQLiteConfig) error {
	c, hash, err := normalizeCredential(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal", ".owner"} {
		if _, err := os.Lstat(c.Path + suffix); !errors.Is(err, os.ErrNotExist) {
			return ErrUnavailable
		}
	}
	f, err := os.OpenFile(c.Path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return ErrUnavailable
	}
	if f.Close() != nil {
		return ErrUnavailable
	}
	db := database(c.Path)
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer conn.Close()
	var mode string
	if conn.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode) != nil || mode != "wal" || durable(ctx, conn) != nil {
		return ErrUnavailable
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, credentialSchema); err != nil {
		return ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO credential_metadata VALUES(1,1,?,?,?,'0',0,0)", c.ServiceID, c.Epoch[:], hash[:]); err != nil {
		return ErrUnavailable
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return ErrUnavailable
	}
	return nil
}

func OpenCredentialSQLite(ctx context.Context, c CredentialSQLiteConfig) (*CredentialSQLite, error) {
	return openCredentialSQLite(ctx, c, time.Now)
}
func openCredentialSQLite(ctx context.Context, c CredentialSQLiteConfig, clock func() time.Time) (*CredentialSQLite, error) {
	c, hash, err := normalizeCredential(c)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	owner, err := os.OpenFile(c.Path+".owner", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, ErrUnavailable
	}
	ownerInfo, statErr := owner.Stat()
	if statErr != nil || runtime.GOOS == "windows" && !os.SameFile(ownerInfo, ownerInfo) {
		_ = owner.Close()
		return nil, ErrUnavailable
	}
	if owner.Close() != nil {
		return nil, ErrUnavailable
	}
	s := &CredentialSQLite{config: c, hash: hash, clock: clock, needsFull: true, gate: make(chan struct{}, 1)}
	s.files[2] = ownerInfo
	fail := func() (*CredentialSQLite, error) {
		if s.db != nil {
			_ = s.db.Close()
		}
		if current, err := os.Lstat(c.Path + ".owner"); err == nil && os.SameFile(current, s.files[2]) {
			_ = os.Remove(c.Path + ".owner")
		}
		return nil, ErrUnavailable
	}
	for n, suffix := range []string{"", "-wal", ".owner"} {
		f, err := os.Lstat(c.Path + suffix)
		if err != nil || !f.Mode().IsRegular() {
			return fail()
		}
		if runtime.GOOS == "windows" && !os.SameFile(f, f) {
			return fail()
		}
		if n == 2 && !os.SameFile(f, ownerInfo) {
			return fail()
		}
		s.files[n] = f
	}
	s.db = database(c.Path)
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fail()
	}
	err = durable(ctx, conn)
	var integrity string
	if err == nil {
		err = conn.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&integrity)
	}
	if err == nil && integrity == "ok" {
		_, _, err = s.metadata(ctx, conn)
	} else {
		err = ErrUnavailable
	}
	if err == nil {
		err = s.validateStored(ctx, conn)
	}
	_ = conn.Close()
	if err != nil || !s.filesOK() || ctx.Err() != nil {
		return fail()
	}
	return s, nil
}

func (s *CredentialSQLite) lock(ctx context.Context) error {
	if s == nil || s.gate == nil {
		return ErrUnavailable
	}
	select {
	case s.gate <- struct{}{}:
		if ctx.Err() != nil {
			<-s.gate
			return ErrUnavailable
		}
		return nil
	case <-ctx.Done():
		return ErrUnavailable
	}
}
func (s *CredentialSQLite) unlock() { <-s.gate }
func (s *CredentialSQLite) filesOK() bool {
	if s.closed || s.broken {
		return false
	}
	for n, suffix := range []string{"", "-wal", ".owner"} {
		f, err := os.Lstat(s.config.Path + suffix)
		if err != nil || !f.Mode().IsRegular() || !os.SameFile(f, s.files[n]) {
			s.broken = true
			return false
		}
	}
	return true
}
func (s *CredentialSQLite) metadata(ctx context.Context, r reader) (uint64, int64, error) {
	var version, count int
	var service, cursor string
	var epoch, hash []byte
	var watermark, observed int64
	err := r.QueryRowContext(ctx, `SELECT version,CASE WHEN length(CAST(service AS BLOB))<=64 THEN service END,CASE WHEN length(epoch)=32 THEN epoch END,CASE WHEN length(config_hash)=32 THEN config_hash END,CASE WHEN length(CAST(cursor AS BLOB))<=20 THEN cursor END,clock_ns,observed_ns,(SELECT count(*) FROM credential_metadata) FROM credential_metadata WHERE id=1`).Scan(&version, &service, &epoch, &hash, &cursor, &watermark, &observed, &count)
	now := s.clock()
	if err != nil || version != 1 || count != 1 || service != s.config.ServiceID || string(epoch) != string(s.config.Epoch[:]) || string(hash) != string(s.hash[:]) || watermark < 0 || observed < 0 || observed > watermark || now.Unix() < 1 || now.Unix() > 9223372036 || now.UnixNano() < watermark {
		return 0, 0, ErrUnavailable
	}
	value, err := strconv.ParseUint(cursor, 10, 64)
	if err != nil || strconv.FormatUint(value, 10) != cursor {
		return 0, 0, ErrUnavailable
	}
	return value, observed, nil
}
func (s *CredentialSQLite) validEntry(e CredentialEntry) bool {
	return e.Validate() == nil && slices.Contains(s.config.Owners, e.ServiceID)
}
func (s *CredentialSQLite) validateStored(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `SELECT CASE WHEN length(CAST(kind AS BLOB))<=18 THEN kind END,CASE WHEN length(CAST(service AS BLOB))<=64 THEN service END,CASE WHEN length(CAST(value AS BLOB))<=256 THEN value END FROM credential_revoked LIMIT ?`, s.config.Capacity+1)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var e CredentialEntry
		count++
		if count > s.config.Capacity || rows.Scan(&e.Kind, &e.ServiceID, &e.Value) != nil || !s.validEntry(e) {
			return ErrUnavailable
		}
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// Invalidate closes freshness without waiting on the SQLite gate. Already running
// operations cannot publish an allow lease over this generation. Recovery needs
// a new Full; known tombstones are retained. This method supplies no worker.
func (s *CredentialSQLite) Invalidate() {
	if s != nil {
		s.invalidations.Add(1)
	}
}

func (s *CredentialSQLite) validUpdate(u CredentialUpdate, now time.Time) bool {
	if len(u.Entries) > s.config.MaxBatch || u.Epoch != s.config.Epoch || u.Gap || u.ObservedAt.After(now) || !now.Before(u.ValidUntil) || !u.ObservedAt.Equal(time.Unix(u.ObservedAt.Unix(), 0)) || !u.ValidUntil.Equal(time.Unix(u.ValidUntil.Unix(), 0)) {
		return false
	}
	response := v1.CredentialRevocationsResponse{ServiceID: s.config.ServiceID, Scope: "credential", Epoch: hex.EncodeToString(s.config.Epoch[:]), Full: u.Full, BaseCursor: v1.U64(u.BaseCursor), Cursor: v1.U64(u.Cursor), ObservedAt: v1.U64(u.ObservedAt.Unix()), ValidUntil: v1.U64(u.ValidUntil.Unix()), Entries: u.Entries}
	if response.Entries == nil {
		response.Entries = []CredentialEntry{}
	}
	if response.Validate() != nil {
		return false
	}
	for _, e := range u.Entries {
		if !s.validEntry(e) {
			return false
		}
	}
	return true
}

// Apply atomically merges permanent tombstones and cursor. Any actual failed
// attempt invalidates freshness, including cancellation while waiting for the
// gate. Bounded operations retain ownership until SQL cleanup really finishes.
func (s *CredentialSQLite) Apply(parent context.Context, u CredentialUpdate) error {
	if s == nil {
		return ErrUnavailable
	}
	return s.apply(parent, u, nil, s.invalidations.Load())
}
func (s *CredentialSQLite) apply(parent context.Context, u CredentialUpdate, owner *Synchronizer, generation uint64) (err error) {
	defer func() {
		if err != nil && !errors.Is(err, ErrInUse) {
			s.Invalidate()
		}
	}()
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	invalidated := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { s.Invalidate(); close(invalidated) })
	defer func() {
		if !stop() {
			<-invalidated
		}
	}()
	if err = s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()
	if s.syncOwner != nil && s.syncOwner != owner {
		return ErrInUse
	}
	if generation != s.invalidations.Load() {
		return ErrUnavailable
	}
	var acquired time.Time
	// SQL rollback/connection cleanup run before this fence and before gate release.
	defer func() {
		if err == nil && (!s.filesOK() || ctx.Err() != nil || s.invalidations.Load() != generation || !s.clock().Before(u.ValidUntil) || s.clock().Before(acquired)) {
			s.needsFull = true
			s.until = time.Time{}
			err = ErrUnavailable
		}
	}()
	priorFull := s.needsFull || s.validatedGeneration != generation || !s.clock().Before(s.until)
	s.needsFull = true
	s.until = time.Time{}
	if !s.filesOK() {
		return ErrUnavailable
	}
	if !s.validUpdate(u, s.clock()) {
		return ErrConfig
	}
	if priorFull && !u.Full {
		return ErrUnavailable
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer conn.Close()
	if durable(ctx, conn) != nil {
		return ErrUnavailable
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	acquired = s.clock()
	now := acquired
	cursor, observed, err := s.metadata(ctx, tx)
	if err != nil {
		return err
	}
	if !s.validUpdate(u, now) || u.Cursor < cursor || u.ObservedAt.UnixNano() < observed || !u.Full && u.BaseCursor != cursor {
		return ErrConfig
	}
	for _, e := range u.Entries {
		if _, err = tx.ExecContext(ctx, "INSERT INTO credential_revoked VALUES(?,?,?) ON CONFLICT(kind,service,value) DO NOTHING", e.Kind, e.ServiceID, e.Value); err != nil {
			return ErrUnavailable
		}
	}
	var count int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM credential_revoked").Scan(&count) != nil || count > s.config.Capacity {
		return ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, "UPDATE credential_metadata SET cursor=?,clock_ns=max(clock_ns,?),observed_ns=? WHERE id=1", strconv.FormatUint(u.Cursor, 10), now.UnixNano(), u.ObservedAt.UnixNano()); err != nil {
		return ErrUnavailable
	}
	if !s.filesOK() || ctx.Err() != nil || !s.clock().Before(u.ValidUntil) || s.clock().Before(now) || s.invalidations.Load() != generation {
		return ErrUnavailable
	}
	if tx.Commit() != nil {
		s.broken = true
		return ErrUnavailable
	}
	// Commit/cleanup may outlive the snapshot or an independent failure fence.
	if !s.filesOK() || ctx.Err() != nil || !s.clock().Before(u.ValidUntil) || s.clock().Before(now) || s.invalidations.Load() != generation {
		return ErrUnavailable
	}
	s.needsFull = false
	s.validatedGeneration = generation
	s.until = u.ValidUntil
	return nil
}

// CheckCredential checks one already verified public target AND its owner-wide
// service tombstone. Callers must check every relevant TLS/grant/HMAC target and
// independently enforce authentication, policy and original hard deadlines.
func (s *CredentialSQLite) CheckCredential(parent context.Context, target CredentialEntry) (time.Time, error) {
	return s.checkCredential(parent, target, true)
}

// CheckCredentialFreshness returns the original authoritative freshness bound for
// renewal probes. Context bounds the operation, not the returned freshness: the
// caller MUST combine it with the original exchange/credential hard deadlines.
// This does not grant authorization or extend the source snapshot's lifetime.
func (s *CredentialSQLite) CheckCredentialFreshness(parent context.Context, target CredentialEntry) (time.Time, error) {
	return s.checkCredential(parent, target, false)
}

func credentialOperationLive(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	return !ok || time.Now().Before(deadline)
}

func (s *CredentialSQLite) checkCredential(parent context.Context, target CredentialEntry, bindContext bool) (until time.Time, err error) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	if err = s.lock(ctx); err != nil {
		// A canceled reader that never acquired the gate observed no source
		// failure. Keep timeout, ordinary admission and store failures fail closed.
		if bindContext || ctx.Err() != context.Canceled {
			s.Invalidate()
		}
		return time.Time{}, err
	}
	defer s.unlock()
	if !bindContext {
		// A sibling probe or the request itself may cancel during the watermark
		// write. Finish under the same absolute deadline so cancel cannot make the
		// commit ambiguous. Discard its result for the canceled caller only.
		deadline, _ := ctx.Deadline()
		var end context.CancelFunc
		ctx, end = context.WithDeadline(context.WithoutCancel(ctx), deadline)
		defer end()
		defer func() {
			if err == nil && !credentialOperationLive(parent) {
				until, err = time.Time{}, ErrUnavailable
			}
		}()
	}
	defer func() {
		if err != nil && !errors.Is(err, ErrConfig) && !errors.Is(err, ErrCredentialRevoked) {
			s.Invalidate()
		}
	}()
	generation := s.invalidations.Load()
	var acquired time.Time
	defer func() {
		if err == nil && (!s.filesOK() || !credentialOperationLive(ctx) || s.invalidations.Load() != generation || !s.clock().Before(until) || s.clock().Before(acquired)) {
			until = time.Time{}
			err = ErrUnavailable
		}
	}()
	if !s.filesOK() || s.needsFull || s.validatedGeneration != generation || !s.clock().Before(s.authorityUntil()) {
		return time.Time{}, ErrUnavailable
	}
	if !s.validEntry(target) {
		return time.Time{}, ErrConfig
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	defer conn.Close()
	if durable(ctx, conn) != nil {
		return time.Time{}, ErrUnavailable
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	defer tx.Rollback()
	acquired = s.clock()
	if _, _, err = s.metadata(ctx, tx); err != nil {
		return time.Time{}, err
	}
	var exists int
	err = tx.QueryRowContext(ctx, "SELECT 1 FROM credential_revoked WHERE service=? AND ((kind='service' AND value='') OR (kind=? AND value=?)) LIMIT 1", target.ServiceID, target.Kind, target.Value).Scan(&exists)
	if err == nil {
		return time.Time{}, ErrCredentialRevoked
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrUnavailable
	}
	until = s.authorityUntil()
	if deadline, ok := parent.Deadline(); bindContext && ok && deadline.Before(until) {
		until = deadline
	}
	if !s.filesOK() || !credentialOperationLive(ctx) || !s.clock().Before(until) || s.clock().Before(acquired) {
		return time.Time{}, ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, "UPDATE credential_metadata SET clock_ns=max(clock_ns,?) WHERE id=1", s.clock().UnixNano()); err != nil {
		return time.Time{}, ErrUnavailable
	}
	if tx.Commit() != nil {
		s.broken = true
		return time.Time{}, ErrUnavailable
	}
	if !s.filesOK() || !credentialOperationLive(ctx) || s.invalidations.Load() != generation || !s.clock().Before(until) || s.clock().Before(acquired) {
		return time.Time{}, ErrUnavailable
	}
	return until, nil
}

// Position exposes coordinates only; it grants no credential authority.
func (s *CredentialSQLite) Position(parent context.Context) (position Position, err error) {
	defer func() {
		if err != nil {
			s.Invalidate()
		}
	}()
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	if err := s.lock(ctx); err != nil {
		return Position{}, err
	}
	defer s.unlock()
	if !s.filesOK() {
		return Position{}, ErrUnavailable
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return Position{}, ErrUnavailable
	}
	defer conn.Close()
	cursor, _, err := s.metadata(ctx, conn)
	if err != nil {
		return Position{}, err
	}
	if !s.filesOK() || ctx.Err() != nil {
		return Position{}, ErrUnavailable
	}
	full := s.needsFull || s.validatedGeneration != s.invalidations.Load() || !s.clock().Before(s.authorityUntil())
	until := s.authorityUntil()
	if full {
		until = time.Time{}
	}
	return Position{Epoch: s.config.Epoch, Cursor: cursor, FullRequired: full, ValidUntil: until}, nil
}

// Close waits for actual operations; callers must stop/join producers and checks
// first. A successful close removes only this store's own exclusive owner file.
func (s *CredentialSQLite) Close() error {
	if s == nil {
		return nil
	}
	if err := s.lock(context.Background()); err != nil {
		return err
	}
	defer s.unlock()
	if s.closed {
		return nil
	}
	if s.syncOwner != nil {
		return ErrInUse
	}
	s.Invalidate()
	s.closed = true
	if s.db.Close() != nil {
		return ErrUnavailable
	}
	owner, err := os.Lstat(s.config.Path + ".owner")
	if err != nil || !os.SameFile(owner, s.files[2]) {
		return ErrUnavailable
	}
	if os.Remove(s.config.Path+".owner") != nil {
		return ErrUnavailable
	}
	return nil
}

// Called under the store gate. Static source credentials bound the revocation
// lease even when no further polling attempt is made.
func (s *CredentialSQLite) authorityUntil() time.Time {
	until := s.until
	if s.syncOwner != nil && s.syncOwner.expires.Before(until) {
		until = s.syncOwner.expires
	}
	return until
}
