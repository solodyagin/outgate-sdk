package revocation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"time"
)

// CredentialSyncConfig enables an independent fixed-authority service-mTLS
// credential fetcher. URLs/roots/credentials come only from trusted deployment.
// Static credential rotation requires Shutdown and a newly constructed owner.
type CredentialSyncConfig struct {
	Store                          *CredentialSQLite
	Endpoint, TrustDomain, GrantID string
	ServerRoots                    *x509.CertPool
	Certificate                    tls.Certificate
	CredentialExpiresAt            time.Time
	Interval, Timeout              time.Duration // defaults2s/2s, may only be tightened
}

// CredentialSynchronizer owns one producer on a borrowed CredentialSQLite. New
// starts no worker. Sync/Run are blocking and mutually exclusive; Shutdown must
// join actual HTTP Read/Close, transaction and Run cleanup before store Close.
type CredentialSynchronizer struct{ sync *Synchronizer }

func NewCredentialSynchronizer(ctx context.Context, c CredentialSyncConfig) (*CredentialSynchronizer, error) {
	if c.Store == nil {
		return nil, ErrConfig
	}
	s, err := newSynchronizer(ctx, SyncConfig{Endpoint: c.Endpoint, TrustDomain: c.TrustDomain, GrantID: c.GrantID, ServerRoots: c.ServerRoots, Certificate: c.Certificate, CredentialExpiresAt: c.CredentialExpiresAt, Interval: c.Interval, Timeout: c.Timeout}, c.Store)
	if err != nil {
		return nil, err
	}
	return &CredentialSynchronizer{sync: s}, nil
}

// Sync performs one strict credential GET and atomic durable Apply, without
// redirects or retries. Any failed attempt closes freshness and requires Full.
func (s *CredentialSynchronizer) Sync(ctx context.Context) error {
	if s == nil {
		return ErrConfig
	}
	return s.sync.Sync(ctx)
}

// Run polls start-to-start at Interval<=2s, with one actual attempt and no queue.
// Cancellation closes freshness; Shutdown is still required to release the store.
func (s *CredentialSynchronizer) Run(ctx context.Context) error {
	if s == nil {
		return ErrConfig
	}
	return s.sync.Run(ctx)
}

// Shutdown cancels attempts and waits for actual cleanup. Timeout retains the
// producer owner and fail-closed state; a later Shutdown may finish the join.
func (s *CredentialSynchronizer) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	return s.sync.Shutdown(ctx)
}
