// Package revocation stores trusted recipient revocation snapshots.
// SQLite and Synchronizer implement the user profile. CredentialSQLite stores
// independent permanent credential tombstones; CredentialSynchronizer supplies
// their separately configured service-mTLS fetching.
package revocation

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/solodyagin/outgate-sdk/delegation"
	"modernc.org/sqlite"
)

var (
	ErrConfig      = errors.New("outgate: invalid revocation configuration/update")
	ErrUnavailable = errors.New("outgate: revocation state unavailable")
	ErrRevoked     = errors.New("outgate: user authority revoked")
)

type SQLiteConfig struct {
	Path, ServiceID    string
	Epoch              [32]byte // independently provisioned authority epoch; never inferred from an update
	Capacity, MaxBatch int
}

// Entry revokes one issuer-scoped sid, jti or issuer_key through ExpiresAt.
// Input slices/entries must remain immutable during Apply.
type Entry struct {
	Kind, Issuer, Value string
	ExpiresAt           time.Time
}

// Update is an in-process trusted input, not a wire codec. The caller must
// authenticate the authority, recipient filtering and completeness before Apply.
// Delta BaseCursor must equal the committed cursor; gaps require a new Full.
// Full snapshots merge unexpired known revocations, so omissions cannot un-revoke.
type Update struct {
	Epoch                  [32]byte
	BaseCursor, Cursor     uint64
	Full, Gap              bool
	ObservedAt, ValidUntil time.Time
	Entries                []Entry
}

type SQLite struct {
	db                        *sql.DB
	config                    SQLiteConfig
	files                     [3]os.FileInfo
	gate                      chan struct{}
	closed, broken, needsFull bool
	until                     time.Time
	clock                     func() time.Time
	syncOwner                 *Synchronizer
	invalidations             atomic.Uint64
	validatedGeneration       uint64
}

const schema = `
CREATE TABLE metadata(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL CHECK(version=1),service TEXT NOT NULL CHECK(length(service) BETWEEN 1 AND 64),epoch BLOB NOT NULL CHECK(length(epoch)=32),capacity INTEGER NOT NULL CHECK(capacity BETWEEN 1 AND 1000000),cursor TEXT NOT NULL CHECK(length(cursor) BETWEEN 1 AND 20),clock_ns INTEGER NOT NULL,observed_ns INTEGER NOT NULL) STRICT;
CREATE TABLE revoked(kind TEXT NOT NULL CHECK(kind IN ('sid','jti','issuer_key')),issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 1 AND 2048),value TEXT NOT NULL CHECK(length(value) BETWEEN 1 AND 256),expires_ns INTEGER NOT NULL CHECK(expires_ns>0),PRIMARY KEY(kind,issuer,value)) STRICT;
CREATE INDEX revoked_expiry ON revoked(expires_ns);
`

func normalize(c SQLiteConfig) (SQLiteConfig, error) {
	if c.Path == "" || !text(c.ServiceID, 64) || c.Epoch == [32]byte{} || c.Capacity < 1 || c.Capacity > 1000000 || c.MaxBatch < 1 || c.MaxBatch > 4096 || c.MaxBatch > c.Capacity {
		return c, ErrConfig
	}
	p, err := filepath.Abs(c.Path)
	if err != nil || strings.HasPrefix(filepath.ToSlash(p), "//") {
		return c, ErrConfig
	}
	c.Path = p
	return c, nil
}
func text(s string, max int) bool {
	return len(s) > 0 && len(s) <= max && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n")
}
func database(path string) *sql.DB {
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p}
	u.RawQuery = url.Values{"mode": {"rw"}, "_txlock": {"immediate"}, "_pragma": {"busy_timeout(1000)", "synchronous(FULL)"}}.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		panic("outgate: SQLite driver missing")
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	return db
}
func durable(ctx context.Context, c *sql.Conn) error {
	var mode string
	var level int
	if c.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode) != nil || mode != "wal" || c.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&level) != nil || level != 2 {
		return ErrUnavailable
	}
	return c.Raw(func(raw any) error { _, err := raw.(sqlite.FileControl).FileControlPersistWAL("main", 1); return err })
}

// InitializeSQLite only provisions a new dedicated file. It never repairs or
// replaces existing state. Provisioning failures leave files for inspection.
func InitializeSQLite(ctx context.Context, c SQLiteConfig) error {
	c, err := normalize(c)
	if err != nil {
		return err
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
	if _, err = tx.ExecContext(ctx, schema); err != nil {
		return ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO metadata VALUES(1,1,?,?,?,'0',0,0)", c.ServiceID, c.Epoch[:], c.Capacity); err != nil {
		return ErrUnavailable
	}
	if tx.Commit() != nil {
		return ErrUnavailable
	}
	return nil
}

// OpenSQLite requires existing DB/WAL and a single owner. A crash leaves .owner
// behind: stop all owners and perform explicit recovery before removing it.
// Every open requires a fresh Full, regardless of persisted cursor or snapshots.
func OpenSQLite(ctx context.Context, c SQLiteConfig) (*SQLite, error) {
	return openSQLite(ctx, c, time.Now)
}
func openSQLite(ctx context.Context, c SQLiteConfig, clock func() time.Time) (*SQLite, error) {
	c, err := normalize(c)
	if err != nil {
		return nil, err
	}
	owner, err := os.OpenFile(c.Path+".owner", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, ErrUnavailable
	}
	if owner.Close() != nil {
		return nil, ErrUnavailable
	}
	s := &SQLite{config: c, gate: make(chan struct{}, 1), needsFull: true, clock: clock}
	fail := func() (*SQLite, error) {
		if s.db != nil {
			_ = s.db.Close()
		}
		_ = os.Remove(c.Path + ".owner")
		return nil, ErrUnavailable
	}
	for i, suffix := range []string{"", "-wal", ".owner"} {
		f, err := os.Lstat(c.Path + suffix)
		if err != nil || !f.Mode().IsRegular() {
			return fail()
		}
		// Resolve lazy Windows file IDs before the path can be replaced. Do not
		// open extra descriptors on Unix: closing one can release SQLite locks.
		if runtime.GOOS == "windows" && !os.SameFile(f, f) {
			return fail()
		}
		s.files[i] = f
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
	var count int
	if err == nil {
		err = conn.QueryRowContext(ctx, "SELECT count(*) FROM revoked").Scan(&count)
		if count > c.Capacity {
			err = ErrUnavailable
		}
	}
	_ = conn.Close()
	if err != nil {
		return fail()
	}
	return s, nil
}

func (s *SQLite) lock(ctx context.Context) error {
	if s == nil || s.gate == nil {
		return ErrUnavailable
	}
	select {
	case s.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *SQLite) unlock() { <-s.gate }
func (s *SQLite) filesOK() bool {
	if s.closed || s.broken {
		return false
	}
	for i, suffix := range []string{"", "-wal", ".owner"} {
		f, err := os.Lstat(s.config.Path + suffix)
		if err != nil || !f.Mode().IsRegular() || !os.SameFile(f, s.files[i]) {
			s.broken = true
			return false
		}
	}
	return true
}

type reader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *SQLite) metadata(ctx context.Context, r reader) (uint64, int64, error) {
	var version, capacity int
	var service, cursor string
	var epoch []byte
	var watermark, observed int64
	if r.QueryRowContext(ctx, "SELECT version,CASE WHEN length(service)<=64 THEN service END,CASE WHEN length(epoch)=32 THEN epoch END,capacity,CASE WHEN length(cursor)<=20 THEN cursor END,clock_ns,observed_ns FROM metadata WHERE id=1").Scan(&version, &service, &epoch, &capacity, &cursor, &watermark, &observed) != nil || version != 1 || capacity != s.config.Capacity || service != s.config.ServiceID || string(epoch) != string(s.config.Epoch[:]) || watermark < 0 || observed < 0 || s.clock().UnixNano() < watermark {
		return 0, 0, ErrUnavailable
	}
	value, err := strconv.ParseUint(cursor, 10, 64)
	if err != nil || strconv.FormatUint(value, 10) != cursor {
		return 0, 0, ErrUnavailable
	}
	return value, observed, nil
}

// Apply commits entries and cursor atomically with WAL/FULL. Any failed update
// closes freshness and requires Full recovery; known revocations remain durable.
func (s *SQLite) Apply(ctx context.Context, u Update) error {
	if s == nil {
		return ErrUnavailable
	}
	return s.apply(ctx, u, nil, s.invalidations.Load())
}

func (s *SQLite) invalidate() { s.invalidations.Add(1) }

func (s *SQLite) apply(ctx context.Context, u Update, owner *Synchronizer, generation uint64) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()
	if s.syncOwner != nil && s.syncOwner != owner {
		return ErrInUse
	}
	if generation != s.invalidations.Load() {
		return ErrUnavailable
	}
	priorFull := s.needsFull || s.validatedGeneration != generation || !s.clock().Before(s.until)
	s.needsFull = true
	s.until = time.Time{}
	now := s.clock()
	if !s.filesOK() {
		return ErrUnavailable
	}
	if u.Epoch != s.config.Epoch || u.Gap || len(u.Entries) > s.config.MaxBatch || u.ObservedAt.IsZero() || u.ObservedAt.After(now) || !now.Before(u.ValidUntil) || u.ValidUntil.After(u.ObservedAt.Add(30*time.Second)) || u.ObservedAt.UnixNano() < 0 || u.ValidUntil.UnixNano() < 0 {
		return ErrConfig
	}
	if priorFull && !u.Full {
		return ErrUnavailable
	}
	for _, e := range u.Entries {
		if !validEntry(e, now) {
			return ErrConfig
		}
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
	cursor, observed, err := s.metadata(ctx, tx)
	if err != nil {
		return err
	}
	if u.Cursor < cursor || u.ObservedAt.UnixNano() < observed || (!u.Full && u.BaseCursor != cursor) || (!u.Full && u.Cursor == cursor && len(u.Entries) != 0) {
		return ErrConfig
	}
	// Bound cleanup as well as input work. Excess stale rows fail closed on quota.
	if _, err = tx.ExecContext(ctx, "DELETE FROM revoked WHERE rowid IN (SELECT rowid FROM revoked WHERE expires_ns<=? LIMIT 4096)", now.UnixNano()); err != nil {
		return ErrUnavailable
	}
	for _, e := range u.Entries {
		if _, err = tx.ExecContext(ctx, "INSERT INTO revoked VALUES(?,?,?,?) ON CONFLICT(kind,issuer,value) DO UPDATE SET expires_ns=max(expires_ns,excluded.expires_ns)", e.Kind, e.Issuer, e.Value, e.ExpiresAt.UnixNano()); err != nil {
			return ErrUnavailable
		}
	}
	var count int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM revoked").Scan(&count) != nil || count > s.config.Capacity {
		return ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, "UPDATE metadata SET cursor=?,clock_ns=max(clock_ns,?),observed_ns=? WHERE id=1", strconv.FormatUint(u.Cursor, 10), now.UnixNano(), u.ObservedAt.UnixNano()); err != nil {
		return ErrUnavailable
	}
	if !s.filesOK() || ctx.Err() != nil || !s.clock().Before(u.ValidUntil) {
		return ErrUnavailable
	}
	if tx.Commit() != nil {
		s.broken = true
		return ErrUnavailable
	}
	s.needsFull = false
	s.validatedGeneration = generation
	s.until = u.ValidUntil
	return nil
}
func validEntry(e Entry, now time.Time) bool {
	return (e.Kind == "sid" || e.Kind == "jti" || e.Kind == "issuer_key") && text(e.Issuer, 2048) && text(e.Value, 256) && now.Before(e.ExpiresAt) && e.ExpiresAt.UnixNano() > 0
}

// CheckUser matches delivery.RuntimeAuthorityConfig.CheckUser. It grants no
// registration, route, key-health or replay authority. All are checked separately.
func (s *SQLite) CheckUser(ctx context.Context, id delegation.Identity) (time.Time, error) {
	if err := s.lock(ctx); err != nil {
		return time.Time{}, err
	}
	defer s.unlock()
	generation := s.invalidations.Load()
	now := s.clock()
	if !s.filesOK() || s.needsFull || s.validatedGeneration != generation || !now.Before(s.until) {
		return time.Time{}, ErrUnavailable
	}
	if id.Target != s.config.ServiceID || !text(id.Issuer, 2048) || !text(id.SessionID, 256) || !text(id.TokenID, 256) || !text(id.KeyID, 256) || !text(id.Subject, 256) || !text(id.Actor, 64) || !now.Before(id.ExpiresAt) {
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
	if _, _, err = s.metadata(ctx, tx); err != nil {
		return time.Time{}, err
	}
	var revoked int
	err = tx.QueryRowContext(ctx, "SELECT 1 FROM revoked WHERE issuer=? AND expires_ns>? AND ((kind='sid' AND value=?) OR (kind='jti' AND value=?) OR (kind='issuer_key' AND value=?)) LIMIT 1", id.Issuer, now.UnixNano(), id.SessionID, id.TokenID, id.KeyID).Scan(&revoked)
	if err == nil {
		return time.Time{}, ErrRevoked
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrUnavailable
	}
	if !s.filesOK() || ctx.Err() != nil || !s.clock().Before(s.until) {
		return time.Time{}, ErrUnavailable
	}
	until := s.until
	if id.ExpiresAt.Before(until) {
		until = id.ExpiresAt
	}
	if _, err = tx.ExecContext(ctx, "UPDATE metadata SET clock_ns=max(clock_ns,?) WHERE id=1", s.clock().UnixNano()); err != nil {
		return time.Time{}, ErrUnavailable
	}
	if tx.Commit() != nil {
		s.broken = true
		return time.Time{}, ErrUnavailable
	}
	if s.invalidations.Load() != generation || !s.clock().Before(until) {
		return time.Time{}, ErrUnavailable
	}
	return until, nil
}

// Close waits for current operations. Stop/join handlers and sync callbacks first.
func (s *SQLite) Close() error {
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
	s.closed = true
	err := s.db.Close()
	if err != nil {
		return ErrUnavailable
	}
	owner, statErr := os.Lstat(s.config.Path + ".owner")
	if statErr != nil || !os.SameFile(owner, s.files[2]) {
		return ErrUnavailable
	}
	if os.Remove(s.config.Path+".owner") != nil {
		return ErrUnavailable
	}
	return nil
}

// Position exposes only synchronization coordinates. FullRequired is true after
// restart, failed Apply, gap or freshness expiry. It never grants user authority.
type Position struct {
	Epoch        [32]byte
	Cursor       uint64
	FullRequired bool
	ValidUntil   time.Time
}

func (s *SQLite) Position(ctx context.Context) (Position, error) {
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
	full := s.needsFull || s.validatedGeneration != s.invalidations.Load() || !s.clock().Before(s.until)
	return Position{Epoch: s.config.Epoch, Cursor: cursor, FullRequired: full, ValidUntil: s.until}, nil
}
