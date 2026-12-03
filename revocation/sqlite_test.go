package revocation

import (
	"context"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
)

func setup(t *testing.T) (*SQLite, SQLiteConfig, *time.Time) {
	t.Helper()
	c := SQLiteConfig{Path: filepath.Join(t.TempDir(), "revocations.db"), ServiceID: "target", Epoch: [32]byte{1}, Capacity: 8, MaxBatch: 8}
	if err := InitializeSQLite(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s, err := openSQLite(t.Context(), c, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, c, &now
}
func update(c SQLiteConfig, now time.Time, cursor uint64, entries ...Entry) Update {
	return Update{Epoch: c.Epoch, Cursor: cursor, Full: true, ObservedAt: now, ValidUntil: now.Add(20 * time.Second), Entries: entries}
}
func identity(now time.Time) delegation.Identity {
	return delegation.Identity{Issuer: "https://issuer.example", Subject: "user", Actor: "caller", Target: "target", KeyID: "issuer-1", SessionID: "session-1", TokenID: "token-1", ExpiresAt: now.Add(time.Hour)}
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteSnapshotDeltaReopenAndScope(t *testing.T) {
	for _, kind := range []string{"sid", "jti", "issuer_key"} {
		t.Run(kind, func(t *testing.T) {
			s, c, now := setup(t)
			id := identity(*now)
			if _, err := s.CheckUser(t.Context(), id); !errors.Is(err, ErrUnavailable) {
				t.Fatal("ready before full", err)
			}
			must(t, s.Apply(t.Context(), update(c, *now, 1)))
			until, err := s.CheckUser(t.Context(), id)
			must(t, err)
			if !until.Equal(now.Add(20 * time.Second)) {
				t.Fatal("wrong freshness")
			}
			value := map[string]string{"sid": id.SessionID, "jti": id.TokenID, "issuer_key": id.KeyID}[kind]
			delta := update(c, *now, 2, Entry{Kind: kind, Issuer: id.Issuer, Value: value, ExpiresAt: now.Add(time.Minute)})
			delta.Full = false
			delta.BaseCursor = 1
			must(t, s.Apply(t.Context(), delta))
			if _, err := s.CheckUser(t.Context(), id); !errors.Is(err, ErrRevoked) {
				t.Fatal("revocation ignored", err)
			}
			other := id
			other.Issuer = "https://other.example"
			_, err = s.CheckUser(t.Context(), other)
			must(t, err)
			other = id
			other.Target = "other"
			if _, err := s.CheckUser(t.Context(), other); !errors.Is(err, ErrConfig) {
				t.Fatal("scope escaped")
			}
			// Full omission and shorter retention cannot remove a known live revocation.
			must(t, s.Apply(t.Context(), update(c, *now, 2)))
			if _, err := s.CheckUser(t.Context(), id); !errors.Is(err, ErrRevoked) {
				t.Fatal("snapshot unrevoked user")
			}
			must(t, s.Close())
			reopened, err := openSQLite(t.Context(), c, func() time.Time { return *now })
			must(t, err)
			defer reopened.Close()
			p, err := reopened.Position(t.Context())
			must(t, err)
			if p.Cursor != 2 || !p.FullRequired {
				t.Fatal("lost cursor/restart gate")
			}
			if _, err := reopened.CheckUser(t.Context(), id); !errors.Is(err, ErrUnavailable) {
				t.Fatal("persisted freshness reused")
			}
			must(t, reopened.Apply(t.Context(), update(c, *now, 3)))
			if _, err := reopened.CheckUser(t.Context(), id); !errors.Is(err, ErrRevoked) {
				t.Fatal("lost durable revocation")
			}
		})
	}
}

func TestSQLiteFailClosedUpdates(t *testing.T) {
	for _, mode := range []string{"gap", "epoch", "cursor rollback", "cursor mismatch", "observation rollback", "future observation", "stale", "overlong freshness", "batch", "entry", "capacity"} {
		t.Run(mode, func(t *testing.T) {
			s, c, now := setup(t)
			must(t, s.Apply(t.Context(), update(c, *now, 4)))
			u := update(c, *now, 5)
			u.Full = false
			u.BaseCursor = 4
			switch mode {
			case "gap":
				u.Gap = true
			case "epoch":
				u.Epoch[0]++
			case "cursor rollback":
				u.Cursor = 3
			case "cursor mismatch":
				u.BaseCursor = 3
			case "observation rollback":
				u.ObservedAt = now.Add(-time.Second)
			case "future observation":
				u.ObservedAt = now.Add(time.Second)
			case "stale":
				u.ValidUntil = *now
			case "overlong freshness":
				u.ValidUntil = now.Add(31 * time.Second)
			case "batch":
				u.Entries = make([]Entry, 9)
			case "entry":
				u.Entries = []Entry{{Kind: "unknown", Issuer: "issuer", Value: "x", ExpiresAt: now.Add(time.Minute)}}
			case "capacity":
				for i := range 8 {
					u.Entries = append(u.Entries, Entry{Kind: "sid", Issuer: "issuer", Value: string(rune('a' + i)), ExpiresAt: now.Add(time.Minute)})
				}
				must(t, s.Apply(t.Context(), u))
				u.Cursor = 6
				u.BaseCursor = 5
				u.Entries = []Entry{{Kind: "sid", Issuer: "issuer", Value: "extra", ExpiresAt: now.Add(time.Minute)}}
			}
			if err := s.Apply(t.Context(), u); err == nil {
				t.Fatal("invalid update accepted")
			}
			if _, err := s.CheckUser(t.Context(), identity(*now)); !errors.Is(err, ErrUnavailable) {
				t.Fatal("failed update left ready", err)
			}
			p, err := s.Position(t.Context())
			must(t, err)
			expected := uint64(4)
			if mode == "capacity" {
				expected = 5
			}
			if p.Cursor != expected || !p.FullRequired {
				t.Fatal("failed transaction changed cursor/readiness", p)
			}
			recovery := update(c, *now, expected+1)
			recovery.Full = false
			recovery.BaseCursor = expected
			if err := s.Apply(t.Context(), recovery); err == nil {
				t.Fatal("delta recovered failed synchronization")
			}
			recovery.Full = true
			must(t, s.Apply(t.Context(), recovery))
		})
	}
}

func TestSQLiteExpiryRollbackAndFiles(t *testing.T) {
	for _, mode := range []string{"freshness", "entry expiry", "clock rollback", "missing WAL", "replace DB", "missing owner"} {
		t.Run(mode, func(t *testing.T) {
			s, c, now := setup(t)
			id := identity(*now)
			entries := []Entry(nil)
			if mode == "entry expiry" {
				entries = []Entry{{Kind: "sid", Issuer: id.Issuer, Value: id.SessionID, ExpiresAt: now.Add(time.Second)}}
			}
			must(t, s.Apply(t.Context(), update(c, *now, 1, entries...)))
			switch mode {
			case "freshness":
				*now = now.Add(21 * time.Second)
			case "entry expiry":
				*now = now.Add(2 * time.Second)
			case "clock rollback":
				*now = now.Add(2 * time.Second)
				_, err := s.CheckUser(t.Context(), id)
				must(t, err)
				*now = now.Add(-time.Second)
			case "missing WAL":
				// Retire idle driver handles, keeping the SQL pool/store open. This
				// permits real file faults on Windows without testing a closed DB.
				s.db.SetMaxIdleConns(0)
				must(t, os.Remove(c.Path+"-wal"))
			case "replace DB":
				s.db.SetMaxIdleConns(0)
				must(t, os.Rename(c.Path, c.Path+".old"))
				must(t, os.WriteFile(c.Path, []byte("replacement"), 0600))
			case "missing owner":
				must(t, os.Remove(c.Path+".owner"))
			}
			_, err := s.CheckUser(t.Context(), id)
			if (mode == "missing WAL" || mode == "replace DB") && !s.broken {
				t.Fatal("file fence did not detect the fault before SQL reconnect")
			}
			if mode == "entry expiry" {
				must(t, err)
			} else if !errors.Is(err, ErrUnavailable) {
				t.Fatal("failed open", err)
			}
		})
	}
}

func TestSQLiteOwnershipConfigAndUint64(t *testing.T) {
	s, c, now := setup(t)
	if _, err := OpenSQLite(t.Context(), c); !errors.Is(err, ErrUnavailable) {
		t.Fatal("second owner accepted")
	}
	if err := InitializeSQLite(t.Context(), c); err == nil {
		t.Fatal("overwrote database")
	}
	must(t, s.Apply(t.Context(), update(c, *now, math.MaxUint64)))
	p, err := s.Position(t.Context())
	must(t, err)
	if p.Cursor != math.MaxUint64 {
		t.Fatal("cursor truncated")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Apply(ctx, update(c, *now, 0)); err == nil {
		t.Fatal("canceled update accepted")
	}
	must(t, s.Close())
	wrong := c
	wrong.Epoch[0]++
	if _, err := OpenSQLite(t.Context(), wrong); !errors.Is(err, ErrUnavailable) {
		t.Fatal("wrong epoch opened")
	}
	for _, bad := range []SQLiteConfig{{}, {Path: c.Path, ServiceID: "target", Epoch: c.Epoch, Capacity: 8}, {Path: c.Path, ServiceID: "target", Epoch: c.Epoch, Capacity: 1, MaxBatch: 2}} {
		if _, err := OpenSQLite(t.Context(), bad); !errors.Is(err, ErrConfig) {
			t.Fatal("bad config accepted", err)
		}
	}
}

func TestSQLiteConcurrentReadersAndUpdates(t *testing.T) {
	s, c, now := setup(t)
	must(t, s.Apply(t.Context(), update(c, *now, 1)))
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 10 {
				_, err := s.CheckUser(t.Context(), identity(*now))
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Go(func() {
		for cursor := uint64(2); cursor < 12; cursor++ {
			if err := s.Apply(t.Context(), update(c, *now, cursor)); err != nil {
				t.Error(err)
			}
		}
	})
	wg.Wait()
}

func TestSQLiteStaleNeedsFull(t *testing.T) {
	s, c, now := setup(t)
	must(t, s.Apply(t.Context(), update(c, *now, 1)))
	*now = now.Add(21 * time.Second)
	delta := update(c, *now, 2)
	delta.Full = false
	delta.BaseCursor = 1
	if err := s.Apply(t.Context(), delta); err == nil {
		t.Fatal("delta recovered stale snapshot")
	}
	delta.Full = true
	must(t, s.Apply(t.Context(), delta))
}

func TestSQLiteCrashDurability(t *testing.T) {
	if path := os.Getenv("OUTGATE_REVOCATION_CRASH_DB"); path != "" {
		c := SQLiteConfig{Path: path, ServiceID: "target", Epoch: [32]byte{1}, Capacity: 8, MaxBatch: 8}
		s, err := OpenSQLite(context.Background(), c)
		if err != nil {
			os.Exit(2)
		}
		now := time.Now()
		u := update(c, now, 3, Entry{Kind: "sid", Issuer: "https://issuer.example", Value: "session-1", ExpiresAt: now.Add(time.Hour)})
		if s.Apply(context.Background(), u) != nil {
			os.Exit(3)
		}
		os.Exit(0) // committed WAL, no database Close or owner release
	}
	c := SQLiteConfig{Path: filepath.Join(t.TempDir(), "crash.db"), ServiceID: "target", Epoch: [32]byte{1}, Capacity: 8, MaxBatch: 8}
	must(t, InitializeSQLite(t.Context(), c))
	cmd := exec.Command(os.Args[0], "-test.run=^TestSQLiteCrashDurability$")
	cmd.Env = append(os.Environ(), "OUTGATE_REVOCATION_CRASH_DB="+c.Path)
	must(t, cmd.Run())
	if _, err := OpenSQLite(t.Context(), c); !errors.Is(err, ErrUnavailable) {
		t.Fatal("crashed owner bypassed")
	}
	// The child has exited; simulate the explicit operator recovery of its lock.
	must(t, os.Remove(c.Path+".owner"))
	s, err := OpenSQLite(t.Context(), c)
	must(t, err)
	defer s.Close()
	p, err := s.Position(t.Context())
	must(t, err)
	if p.Cursor != 3 || !p.FullRequired {
		t.Fatal("lost crash cursor/gate")
	}
	must(t, s.Apply(t.Context(), update(c, time.Now(), 4)))
	if _, err := s.CheckUser(t.Context(), identity(time.Now())); !errors.Is(err, ErrRevoked) {
		t.Fatal("lost crash revocation", err)
	}
}

func TestSQLiteZeroAndCanceled(t *testing.T) {
	for _, s := range []*SQLite{nil, {}} {
		if _, err := s.CheckUser(t.Context(), delegation.Identity{}); !errors.Is(err, ErrUnavailable) {
			t.Fatal("zero store accepted")
		}
		if err := s.Apply(t.Context(), Update{}); !errors.Is(err, ErrUnavailable) {
			t.Fatal("zero update accepted")
		}
	}
	s, _, now := setup(t)
	s.gate <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
	defer cancel()
	if _, err := s.CheckUser(ctx, identity(*now)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("gate ignored context", err)
	}
	<-s.gate
}

func TestSQLiteFailedWriteRetainsCursor(t *testing.T) {
	s, c, now := setup(t)
	must(t, s.Apply(t.Context(), update(c, *now, 1)))
	// A deterministic DB write fault after validation must roll back entries/cursor.
	_, err := s.db.ExecContext(t.Context(), "CREATE TRIGGER reject_update BEFORE UPDATE ON metadata BEGIN SELECT RAISE(ABORT,'write failure'); END")
	must(t, err)
	if err := s.Apply(t.Context(), update(c, *now, 2, Entry{Kind: "sid", Issuer: "issuer", Value: "sid", ExpiresAt: now.Add(time.Hour)})); err == nil {
		t.Fatal("write fault ignored")
	}
	p, err := s.Position(t.Context())
	must(t, err)
	if p.Cursor != 1 || !p.FullRequired {
		t.Fatal("partial write exposed")
	}
	var count int
	must(t, s.db.QueryRowContext(t.Context(), "SELECT count(*) FROM revoked").Scan(&count))
	if count != 0 {
		t.Fatal("partial revocation committed")
	}
}

func TestSQLiteIdleConnectionRetirementKeepsAuthority(t *testing.T) {
	s, c, now := setup(t)
	must(t, s.Apply(t.Context(), update(c, *now, 1)))
	s.db.SetMaxIdleConns(0)
	if s.db.Stats().OpenConnections != 0 {
		t.Fatal("idle driver connection retained")
	}
	_, err := s.CheckUser(t.Context(), identity(*now))
	must(t, err)
	if s.closed || s.broken {
		t.Fatal("retiring SQL handles closed the authority")
	}
	must(t, s.Apply(t.Context(), update(c, *now, 2)))
}

func TestSQLiteReplacementBeforeFirstFullIsFenced(t *testing.T) {
	s, c, now := setup(t)
	s.db.SetMaxIdleConns(0)
	must(t, os.Rename(c.Path, c.Path+".old"))
	must(t, os.WriteFile(c.Path, []byte("replacement"), 0600))
	if err := s.Apply(t.Context(), update(c, *now, 1)); !errors.Is(err, ErrUnavailable) {
		t.Fatal("replaced DB accepted before first Full", err)
	}
	if !s.broken {
		t.Fatal("replacement bypassed file identity fence")
	}
}
