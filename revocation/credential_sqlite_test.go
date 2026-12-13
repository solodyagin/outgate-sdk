package revocation

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func credentialSetup(t *testing.T) (*CredentialSQLite, CredentialSQLiteConfig, *time.Time) {
	t.Helper()
	c := CredentialSQLiteConfig{Path: filepath.Join(t.TempDir(), "credentials.db"), ServiceID: "recipient", Epoch: [32]byte{1}, Owners: []string{"recipient", "peer", "signer"}, Capacity: 8, MaxBatch: 8}
	must(t, InitializeCredentialSQLite(t.Context(), c))
	now := time.Now().UTC().Truncate(time.Second)
	s, err := openCredentialSQLite(t.Context(), c, func() time.Time { return now })
	must(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s, c, &now
}
func credentialUpdate(c CredentialSQLiteConfig, now time.Time, cursor uint64, entries ...CredentialEntry) CredentialUpdate {
	return CredentialUpdate{Epoch: c.Epoch, Full: true, Cursor: cursor, ObservedAt: now, ValidUntil: now.Add(5 * time.Second), Entries: entries}
}
func credentialTarget(kind string) CredentialEntry {
	return CredentialEntry{Kind: kind, ServiceID: "peer", Value: map[string]string{"service": "", "spki_sha256": strings.Repeat("a", 64), "certificate_serial": "71ab", "grant_id": "AAAAAAAAAAAAAAAAAAAAAA", "hmac_key_id": "key-1"}[kind]}
}

func TestCredentialSQLitePermanentKindsDeltaRestartAndOwnerScope(t *testing.T) {
	for _, kind := range []string{"service", "spki_sha256", "certificate_serial", "grant_id", "hmac_key_id"} {
		t.Run(kind, func(t *testing.T) {
			s, c, now := credentialSetup(t)
			target := credentialTarget(kind)
			if _, err := s.CheckCredential(t.Context(), target); !errors.Is(err, ErrUnavailable) {
				t.Fatal("allowed before Full", err)
			}
			must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 1)))
			until, err := s.CheckCredential(t.Context(), target)
			must(t, err)
			if !until.Equal(now.Add(5 * time.Second)) {
				t.Fatal("freshness reset")
			}
			delta := credentialUpdate(c, *now, 2, target)
			delta.Full = false
			delta.BaseCursor = 1
			must(t, s.Apply(t.Context(), delta))
			if _, err = s.CheckCredential(t.Context(), target); !errors.Is(err, ErrCredentialRevoked) {
				t.Fatal("revocation ignored", err)
			}
			other := target
			other.ServiceID = "signer"
			_, err = s.CheckCredential(t.Context(), other)
			must(t, err)
			unknown := target
			unknown.ServiceID = "unfiltered"
			if _, err = s.CheckCredential(t.Context(), unknown); !errors.Is(err, ErrConfig) {
				t.Fatal("unconfigured owner allowed", err)
			}
			if kind == "service" {
				if _, err = s.CheckCredential(t.Context(), credentialTarget("hmac_key_id")); !errors.Is(err, ErrCredentialRevoked) {
					t.Fatal("owner-wide tombstone ignored")
				}
			}
			must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 2)))
			if _, err = s.CheckCredential(t.Context(), target); !errors.Is(err, ErrCredentialRevoked) {
				t.Fatal("Full omission unrevoked")
			}
			must(t, s.Close())
			*now = now.Add(time.Hour)
			reopened, err := openCredentialSQLite(t.Context(), c, func() time.Time { return *now })
			must(t, err)
			defer reopened.Close()
			p, err := reopened.Position(t.Context())
			must(t, err)
			if p.Cursor != 2 || !p.FullRequired || !p.ValidUntil.IsZero() {
				t.Fatal("restart reused lease/lost position")
			}
			if _, err = reopened.CheckCredential(t.Context(), target); !errors.Is(err, ErrUnavailable) {
				t.Fatal("restart allowed before Full")
			}
			must(t, reopened.Apply(t.Context(), credentialUpdate(c, *now, 3)))
			if _, err = reopened.CheckCredential(t.Context(), target); !errors.Is(err, ErrCredentialRevoked) {
				t.Fatal("expiry or restart lost permanent tombstone")
			}
		})
	}
}

func TestCredentialSQLiteFailClosedUpdatesAndFullRecovery(t *testing.T) {
	for _, mode := range []string{"gap", "epoch", "cursor rollback", "base", "observation rollback", "future", "stale", "overlong", "subsecond", "full base", "duplicate", "unknown owner", "bad serial", "batch", "heartbeat entries", "capacity"} {
		t.Run(mode, func(t *testing.T) {
			s, c, now := credentialSetup(t)
			*now = now.Add(-time.Second)
			must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 4, credentialTarget("hmac_key_id"))))
			*now = now.Add(time.Second)
			u := credentialUpdate(c, *now, 5)
			u.Full = false
			u.BaseCursor = 4
			switch mode {
			case "gap":
				u.Gap = true
			case "epoch":
				u.Epoch[0]++
			case "cursor rollback":
				u.Cursor = 3
			case "base":
				u.BaseCursor = 3
			case "observation rollback":
				u.ObservedAt = now.Add(-2 * time.Second)
			case "future":
				u.ObservedAt = now.Add(time.Second)
			case "stale":
				u.ValidUntil = *now
			case "overlong":
				u.ValidUntil = now.Add(6 * time.Second)
			case "subsecond":
				u.ObservedAt = now.Add(-time.Nanosecond)
			case "full base":
				u.Full = true
			case "duplicate":
				u.Entries = []CredentialEntry{credentialTarget("service"), credentialTarget("service")}
			case "unknown owner":
				u.Entries = []CredentialEntry{{Kind: "service", ServiceID: "unknown"}}
			case "bad serial":
				u.Entries = []CredentialEntry{{Kind: "certificate_serial", ServiceID: "peer", Value: "071ab"}}
			case "batch":
				for n := range 9 {
					u.Entries = append(u.Entries, CredentialEntry{Kind: "hmac_key_id", ServiceID: "peer", Value: fmt.Sprint(n)})
				}
			case "heartbeat entries":
				u.Cursor = 4
				u.Entries = []CredentialEntry{credentialTarget("service")}
			case "capacity":
				for n := range 8 {
					u.Entries = append(u.Entries, CredentialEntry{Kind: "hmac_key_id", ServiceID: "peer", Value: fmt.Sprint(n)})
				}
			}
			if err := s.Apply(t.Context(), u); err == nil {
				t.Fatal("invalid update succeeded")
			}
			p, err := s.Position(t.Context())
			must(t, err)
			if !p.FullRequired || p.Cursor != 4 || !p.ValidUntil.IsZero() {
				t.Fatal("failure did not close or rolled forward cursor")
			}
			if _, err = s.CheckCredential(t.Context(), credentialTarget("service")); !errors.Is(err, ErrUnavailable) {
				t.Fatal("old allow survived failure")
			}
			delta := credentialUpdate(c, *now, 5)
			delta.Full = false
			delta.BaseCursor = 4
			if err = s.Apply(t.Context(), delta); !errors.Is(err, ErrUnavailable) {
				t.Fatal("Delta recovered failed source")
			}
			must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 5)))
			if _, err = s.CheckCredential(t.Context(), credentialTarget("hmac_key_id")); !errors.Is(err, ErrCredentialRevoked) {
				t.Fatal("failure erased permanent history")
			}
		})
	}
}

func TestCredentialSQLiteImmutableProvisioningAndUserIsolation(t *testing.T) {
	s, c, now := credentialSetup(t)
	if err := InitializeCredentialSQLite(t.Context(), c); !errors.Is(err, ErrUnavailable) {
		t.Fatal("existing store replaced")
	}
	if _, err := OpenCredentialSQLite(t.Context(), c); !errors.Is(err, ErrUnavailable) {
		t.Fatal("second owner admitted")
	}
	must(t, s.Close())
	for _, modify := range []func(*CredentialSQLiteConfig){func(c *CredentialSQLiteConfig) { c.Owners = append(c.Owners, "extra") }, func(c *CredentialSQLiteConfig) { c.Capacity++ }, func(c *CredentialSQLiteConfig) { c.MaxBatch-- }, func(c *CredentialSQLiteConfig) { c.Epoch[0]++ }, func(c *CredentialSQLiteConfig) { c.ServiceID = "peer" }} {
		candidate := c
		candidate.Owners = append([]string{}, c.Owners...)
		modify(&candidate)
		if _, err := OpenCredentialSQLite(t.Context(), candidate); !errors.Is(err, ErrUnavailable) {
			t.Fatal("config drift accepted", err)
		}
	}
	c.Owners = []string{"signer", "peer", "recipient"}
	opened, err := openCredentialSQLite(t.Context(), c, func() time.Time { return *now })
	must(t, err)
	defer opened.Close()
	c.Owners[0] = "changed" // detached source config
	must(t, opened.Apply(t.Context(), credentialUpdate(c, *now, 0)))
	if _, err = OpenSQLite(t.Context(), SQLiteConfig{Path: c.Path, ServiceID: c.ServiceID, Epoch: c.Epoch, Capacity: c.Capacity, MaxBatch: c.MaxBatch}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("user reader accepted credential store")
	}
	must(t, opened.Close())
	if _, err = OpenSQLite(t.Context(), SQLiteConfig{Path: c.Path, ServiceID: c.ServiceID, Epoch: c.Epoch, Capacity: c.Capacity, MaxBatch: c.MaxBatch}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("user schema reader accepted credential database")
	}
	user, uc, _ := setup(t)
	must(t, user.Close())
	if _, err = OpenCredentialSQLite(t.Context(), CredentialSQLiteConfig{Path: uc.Path, ServiceID: uc.ServiceID, Epoch: uc.Epoch, Owners: []string{uc.ServiceID}, Capacity: uc.Capacity, MaxBatch: uc.MaxBatch}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("credential reader accepted user database")
	}
}

func TestCredentialSQLiteClockFilesAndMetadataFences(t *testing.T) {
	for _, fault := range []string{"clock", "db", "wal", "owner", "cursor-nul", "hash", "stored-value", "durability"} {
		t.Run(fault, func(t *testing.T) {
			s, c, now := credentialSetup(t)
			must(t, s.Apply(t.Context(), credentialUpdate(c, *now, math.MaxUint64)))
			switch fault {
			case "clock":
				*now = now.Add(-time.Second)
			case "db", "wal", "owner":
				// Release idle SQL descriptors while retaining the live store/pool. A failed
				// file fence must precede any reconnect (also required on Windows).
				s.db.SetMaxIdleConns(0)
				suffix := map[string]string{"db": "", "wal": "-wal", "owner": ".owner"}[fault]
				must(t, os.Rename(c.Path+suffix, c.Path+suffix+".old"))
				must(t, os.WriteFile(c.Path+suffix, []byte("replacement"), 0600))
			case "cursor-nul":
				_, err := s.db.Exec("PRAGMA ignore_check_constraints=ON")
				must(t, err)
				_, err = s.db.Exec("UPDATE credential_metadata SET cursor=?", "0\x00"+strings.Repeat("1", 10000))
				must(t, err)
			case "hash":
				_, err := s.db.Exec("UPDATE credential_metadata SET config_hash=zeroblob(32)")
				must(t, err)
			case "stored-value":
				_, err := s.db.Exec("INSERT INTO credential_revoked VALUES('certificate_serial','peer','00')")
				must(t, err)
				must(t, s.Close())
				_, err = openCredentialSQLite(t.Context(), c, func() time.Time { return *now })
				if !errors.Is(err, ErrUnavailable) {
					t.Fatal("malformed stored target accepted")
				}
				return
			case "durability":
				_, err := s.db.Exec("PRAGMA synchronous=NORMAL")
				must(t, err)
			}
			if _, err := s.CheckCredential(t.Context(), credentialTarget("service")); !errors.Is(err, ErrUnavailable) {
				t.Fatal("fault allowed credential", err)
			}
			if fault == "clock" {
				*now = now.Add(time.Second)
				p, err := s.Position(t.Context())
				must(t, err)
				if !p.FullRequired {
					t.Fatal("clock recovery reused old allow")
				}
			}
		})
	}
}

func TestCredentialSQLiteAtomicWriteFailureAndUint64Boundary(t *testing.T) {
	s, c, now := credentialSetup(t)
	must(t, s.Apply(t.Context(), credentialUpdate(c, *now, math.MaxUint64-1)))
	_, err := s.db.Exec("CREATE TRIGGER reject_update BEFORE UPDATE ON credential_metadata BEGIN SELECT RAISE(FAIL,'blocked'); END")
	must(t, err)
	u := credentialUpdate(c, *now, math.MaxUint64, credentialTarget("service"))
	if err = s.Apply(t.Context(), u); !errors.Is(err, ErrUnavailable) {
		t.Fatal("failed metadata write committed")
	}
	var count int
	must(t, s.db.QueryRow("SELECT count(*) FROM credential_revoked").Scan(&count))
	if count != 0 {
		t.Fatal("tombstone escaped failed transaction")
	}
	_, err = s.db.Exec("DROP TRIGGER reject_update")
	must(t, err)
	must(t, s.Apply(t.Context(), u))
	p, err := s.Position(t.Context())
	must(t, err)
	if p.Cursor != math.MaxUint64 {
		t.Fatal("cursor truncated")
	}
	if err = s.Apply(t.Context(), credentialUpdate(c, *now, 0)); err == nil {
		t.Fatal("uint64 cursor wrapped")
	}
}

func TestCredentialSQLiteInvalidationWhileGateBusyAndContextExpiry(t *testing.T) {
	s, c, now := credentialSetup(t)
	must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 1)))
	must(t, s.lock(t.Context()))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Apply(ctx, credentialUpdate(c, *now, 2)) }()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled Apply succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("gate blocked invalidation")
	}
	if s.invalidations.Load() == 0 {
		t.Fatal("cancel failed to invalidate independent gate")
	}
	s.unlock()
	if _, err := s.CheckCredential(t.Context(), credentialTarget("service")); !errors.Is(err, ErrUnavailable) {
		t.Fatal("canceled attempt left authority")
	}
	must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 2)))
	ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(200*time.Millisecond))
	defer cancel()
	until, err := s.CheckCredential(ctx, credentialTarget("service"))
	must(t, err)
	deadline, _ := ctx.Deadline()
	if until.After(deadline) {
		t.Fatal("lease escaped parent deadline")
	}
}

func TestCredentialSQLiteConcurrentPermanentMerge(t *testing.T) {
	s, c, now := credentialSetup(t)
	must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 0)))
	var wg sync.WaitGroup
	for n := range 8 {
		wg.Go(func() {
			u := credentialUpdate(c, *now, 1, CredentialEntry{Kind: "hmac_key_id", ServiceID: "peer", Value: fmt.Sprint(n)})
			if err := s.Apply(t.Context(), u); err != nil {
				t.Error(err)
			}
			if _, err := s.CheckCredential(t.Context(), u.Entries[0]); !errors.Is(err, ErrCredentialRevoked) {
				t.Error("lost concurrent merge", err)
			}
		})
	}
	wg.Wait()
	var count int
	must(t, s.db.QueryRow("SELECT count(*) FROM credential_revoked").Scan(&count))
	if count != 8 {
		t.Fatal("lost permanent entries")
	}
}

func TestCredentialSQLiteAbruptCommittedRestart(t *testing.T) {
	if os.Getenv("OUTGATE_CREDENTIAL_CRASH_CHILD") == "1" {
		c := CredentialSQLiteConfig{Path: os.Getenv("OUTGATE_CREDENTIAL_CRASH_DB"), ServiceID: "recipient", Epoch: [32]byte{1}, Owners: []string{"recipient", "peer"}, Capacity: 8, MaxBatch: 8}
		if InitializeCredentialSQLite(context.Background(), c) != nil {
			os.Exit(20)
		}
		s, err := OpenCredentialSQLite(context.Background(), c)
		if err != nil {
			os.Exit(21)
		}
		if s.Apply(context.Background(), credentialUpdate(c, time.Now().UTC().Truncate(time.Second), 42, credentialTarget("service"))) != nil {
			os.Exit(22)
		}
		os.Exit(0) // No Close: actual committed WAL and retained owner survive.
	}
	c := CredentialSQLiteConfig{Path: filepath.Join(t.TempDir(), "crash.db"), ServiceID: "recipient", Epoch: [32]byte{1}, Owners: []string{"recipient", "peer"}, Capacity: 8, MaxBatch: 8}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCredentialSQLiteAbruptCommittedRestart$")
	cmd.Env = append(os.Environ(), "OUTGATE_CREDENTIAL_CRASH_CHILD=1", "OUTGATE_CREDENTIAL_CRASH_DB="+c.Path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child failed: %v %s", err, out)
	}
	if _, err := OpenCredentialSQLite(t.Context(), c); !errors.Is(err, ErrUnavailable) {
		t.Fatal("crash owner stolen")
	}
	must(t, os.Remove(c.Path+".owner")) // Explicit test-only stopped-owner recovery.
	s, err := OpenCredentialSQLite(t.Context(), c)
	must(t, err)
	defer s.Close()
	p, err := s.Position(t.Context())
	must(t, err)
	if p.Cursor != 42 || !p.FullRequired {
		t.Fatal("crash lost committed cursor or reused lease")
	}
	must(t, s.Apply(t.Context(), credentialUpdate(c, time.Now().UTC().Truncate(time.Second), 42)))
	if _, err = s.CheckCredential(t.Context(), credentialTarget("hmac_key_id")); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatal("crash lost permanent service revoke")
	}
}

func TestCredentialSQLiteInvalidationFencesInFlightChecksAndApply(t *testing.T) {
	for _, operation := range []string{"check", "apply"} {
		t.Run(operation, func(t *testing.T) {
			s, c, now := credentialSetup(t)
			must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 1)))
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			var once sync.Once
			s.clock = func() time.Time { once.Do(func() { close(entered); <-release }); return *now }
			done := make(chan error, 1)
			go func() {
				if operation == "check" {
					_, err := s.CheckCredential(t.Context(), credentialTarget("service"))
					done <- err
				} else {
					done <- s.Apply(t.Context(), credentialUpdate(c, *now, 2))
				}
			}()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("operation not entered")
			}
			s.Invalidate()
			release <- struct{}{}
			select {
			case err := <-done:
				if !errors.Is(err, ErrUnavailable) {
					t.Fatal("in-flight operation escaped generation", err)
				}
			case <-time.After(time.Second):
				t.Fatal("operation did not return")
			}
			s.clock = func() time.Time { return *now }
			p, err := s.Position(t.Context())
			must(t, err)
			if !p.FullRequired {
				t.Fatal("invalidation recovered itself")
			}
			must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 2)))
		})
	}
}

func TestCredentialSQLiteFreshnessExpiryAndPersistedCheckClock(t *testing.T) {
	s, c, now := credentialSetup(t)
	must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 1)))
	*now = now.Add(2 * time.Second)
	_, err := s.CheckCredential(t.Context(), credentialTarget("service"))
	must(t, err)
	*now = now.Add(-time.Second)
	if _, err = s.CheckCredential(t.Context(), credentialTarget("service")); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Check did not persist clock")
	}
	*now = now.Add(4 * time.Second)
	p, err := s.Position(t.Context())
	must(t, err)
	if !p.FullRequired {
		t.Fatal("expiry or clock failure retained lease")
	}
	delta := credentialUpdate(c, *now, 1)
	delta.Full = false
	delta.BaseCursor = 1
	if err = s.Apply(t.Context(), delta); !errors.Is(err, ErrUnavailable) {
		t.Fatal("stale delta recovered authority")
	}
	must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 1)))
	_, err = s.CheckCredential(t.Context(), credentialTarget("service"))
	must(t, err)
	*now = now.Add(5 * time.Second)
	if _, err = s.CheckCredential(t.Context(), credentialTarget("service")); !errors.Is(err, ErrUnavailable) {
		t.Fatal("exact expiry allowed credential")
	}
}

func TestCredentialSQLiteConfigAndInputBounds(t *testing.T) {
	_, c, _ := credentialSetup(t)
	for _, modify := range []func(*CredentialSQLiteConfig){
		func(c *CredentialSQLiteConfig) { c.Owners = nil }, func(c *CredentialSQLiteConfig) { c.Owners = []string{"peer"} },
		func(c *CredentialSQLiteConfig) { c.Owners = []string{"recipient", "recipient"} }, func(c *CredentialSQLiteConfig) { c.Owners = []string{"recipient", "bad id"} },
		func(c *CredentialSQLiteConfig) { c.ServiceID = "bad id" }, func(c *CredentialSQLiteConfig) { c.Epoch = [32]byte{} },
		func(c *CredentialSQLiteConfig) { c.Capacity = 0 }, func(c *CredentialSQLiteConfig) { c.MaxBatch = 4097 },
		func(c *CredentialSQLiteConfig) { c.MaxBatch = c.Capacity + 1 },
	} {
		candidate := c
		candidate.Owners = append([]string{}, c.Owners...)
		modify(&candidate)
		if err := InitializeCredentialSQLite(t.Context(), candidate); !errors.Is(err, ErrConfig) {
			t.Fatal("invalid provisioning accepted", err)
		}
	}
	s, c, now := credentialSetup(t)
	must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 0)))
	for _, target := range []CredentialEntry{{Kind: "sid", ServiceID: "peer", Value: "user"}, {Kind: "service", ServiceID: "peer", Value: "secret"}, {Kind: "certificate_serial", ServiceID: "peer", Value: strings.Repeat("a", 257)}, {Kind: "spki_sha256", ServiceID: "peer", Value: strings.Repeat("A", 64)}} {
		if _, err := s.CheckCredential(t.Context(), target); !errors.Is(err, ErrConfig) {
			t.Fatal("invalid check target allowed")
		}
	}
	// Future/wrapped nanosecond times must fail validation before SQL writes.
	u := credentialUpdate(c, time.Unix(9223372037, 0), 1)
	if err := s.Apply(t.Context(), u); !errors.Is(err, ErrConfig) {
		t.Fatal("out-of-range timestamp accepted")
	}
}

func TestCredentialSQLiteProbeContextDoesNotResetAuthoritativeFreshness(t *testing.T) {
	s, c, now := credentialSetup(t)
	must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 1)))
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	bound, err := s.CheckCredential(ctx, credentialTarget("service"))
	must(t, err)
	if bound.After(deadline) {
		t.Fatal("ordinary credential lease escaped caller context")
	}
	fresh, err := s.CheckCredentialFreshness(ctx, credentialTarget("service"))
	must(t, err)
	if !fresh.Equal(now.Add(5*time.Second)) || !fresh.After(deadline) {
		t.Fatal("probe deadline replaced authoritative freshness")
	}
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if _, err = s.CheckCredentialFreshness(canceled, credentialTarget("service")); !errors.Is(err, ErrUnavailable) {
		t.Fatal("canceled probe returned freshness")
	}
}

func TestCredentialFreshnessCancellationIsLocal(t *testing.T) {
	for _, stage := range []string{"queued", "transaction", "invalidation", "deadline"} {
		t.Run(stage, func(t *testing.T) {
			s, c, now := credentialSetup(t)
			must(t, s.Apply(t.Context(), credentialUpdate(c, *now, 1)))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			target := credentialTarget("service")
			if stage == "queued" {
				must(t, s.lock(t.Context()))
				cancel()
				_, err := s.CheckCredentialFreshness(ctx, target)
				s.unlock()
				if !errors.Is(err, ErrUnavailable) {
					t.Fatal("canceled gate admitted")
				}
			} else {
				if stage == "deadline" {
					var end context.CancelFunc
					ctx, end = context.WithTimeout(ctx, 100*time.Millisecond)
					defer end()
				}
				// The second clock sample is taken after BeginTx.
				samples := 0
				s.clock = func() time.Time {
					samples++
					if samples == 2 {
						switch stage {
						case "deadline":
							<-ctx.Done()
						case "invalidation":
							s.Invalidate()
							cancel()
						default:
							cancel()
						}
					}
					return *now
				}
				if until, err := s.CheckCredentialFreshness(ctx, target); !until.IsZero() || !errors.Is(err, ErrUnavailable) || ctx.Err() == nil {
					t.Fatal("canceled check returned authority", err)
				}
			}
			position, err := s.Position(t.Context())
			must(t, err)
			if stage == "invalidation" || stage == "deadline" {
				if !position.FullRequired {
					t.Fatal("lost failure fence")
				}
				return
			}
			if position.FullRequired {
				t.Fatal("exchange cancellation revoked unrelated credentials")
			}
			until, err := s.CheckCredentialFreshness(t.Context(), target)
			must(t, err)
			if !until.Equal(now.Add(5 * time.Second)) {
				t.Fatal("unexpected snapshot change")
			}
		})
	}
}
