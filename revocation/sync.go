package revocation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

var ErrInUse = errors.New("outgate: revocation synchronization is in use")

// SyncConfig enables a dedicated, fixed-authority service-mTLS user fetcher.
// This static credential profile requires rebuilding the synchronizer on rotation.
// Gateway authorization of the current certificate/grant remains mandatory.
type SyncConfig struct {
	Store                          *SQLite
	Endpoint, TrustDomain, GrantID string
	ServerRoots                    *x509.CertPool
	Certificate                    tls.Certificate
	CredentialExpiresAt            time.Time     // trusted grant/credential hard deadline
	Interval, Timeout              time.Duration // defaults15s/2s, may only be tightened
}

// Synchronizer exclusively owns synchronization authority on a borrowed SQLite.
// Sync and Run are blocking and mutually exclusive. No worker is started by New.
// Shutdown must finish before closing the store; cancellation never releases a
// still-running HTTP Read/Close, transaction or Run owner.
type Synchronizer struct {
	store                            *SQLite
	endpoint                         url.URL
	client                           *http.Client
	transport                        *http.Transport
	grant                            string
	expires, notBefore               time.Time
	interval, timeout                time.Duration
	ctx                              context.Context
	cancel                           context.CancelFunc
	mu                               sync.Mutex
	active, running, closing, closed bool
	changed                          chan struct{}
}

func NewSynchronizer(ctx context.Context, c SyncConfig) (*Synchronizer, error) {
	if ctx == nil || c.Store == nil || c.ServerRoots == nil || len(c.ServerRoots.Subjects()) == 0 {
		return nil, ErrConfig
	}
	if c.Interval == 0 {
		c.Interval = 15 * time.Second
	}
	if c.Timeout == 0 {
		c.Timeout = 2 * time.Second
	}
	if c.Interval <= 0 || c.Interval > 15*time.Second || c.Timeout <= 0 || c.Timeout > 2*time.Second || c.Timeout > c.Interval {
		return nil, ErrConfig
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(c.Endpoint) == 0 || len(c.Endpoint) > 2048 || len(c.GrantID) < 22 || len(c.GrantID) > 128 {
		return nil, ErrConfig
	}
	endpoint, err := url.Parse(c.Endpoint)
	if err != nil || len(c.Endpoint) > 2048 || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.Hostname() == "" || endpoint.Opaque != "" || endpoint.User != nil || endpoint.Path != "/outgate/revocations" || endpoint.RawPath != "" || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" || endpoint.RawFragment != "" {
		return nil, ErrConfig
	}
	if port := endpoint.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, ErrConfig
		}
	}
	if !syncID(c.Store.config.ServiceID, 64) || len(c.TrustDomain) == 0 || len(c.TrustDomain) > 253 || strings.ContainsAny(c.TrustDomain, ":/\\?#@%[] \t\r\n") {
		return nil, ErrConfig
	}
	grant, err := base64.RawURLEncoding.Strict().DecodeString(c.GrantID)
	if err != nil || len(c.GrantID) < 22 || len(c.GrantID) > 128 || len(grant) < 16 || base64.RawURLEncoding.EncodeToString(grant) != c.GrantID {
		return nil, ErrConfig
	}
	certificate, err := syncCertificate(c.Certificate, c.TrustDomain, c.Store.config.ServiceID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	expiry := c.CredentialExpiresAt
	if expiry.IsZero() || !now.Before(expiry) || now.Before(certificate.Leaf.NotBefore) || !now.Before(certificate.Leaf.NotAfter) {
		return nil, ErrConfig
	}
	if certificate.Leaf.NotAfter.Before(expiry) {
		expiry = certificate.Leaf.NotAfter
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: c.ServerRoots.Clone(), Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: c.Timeout}).DialContext, TLSClientConfig: tlsConfig, TLSHandshakeTimeout: c.Timeout, ResponseHeaderTimeout: c.Timeout, MaxResponseHeaderBytes: 32768, DisableCompression: true, DisableKeepAlives: true, MaxConnsPerHost: 1, MaxIdleConns: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: 30 * time.Second, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	ownCtx, cancel := context.WithCancel(context.Background())
	s := &Synchronizer{store: c.Store, endpoint: *endpoint, grant: c.GrantID, expires: expiry, notBefore: certificate.Leaf.NotBefore, interval: c.Interval, timeout: c.Timeout, transport: transport, ctx: ownCtx, cancel: cancel, changed: make(chan struct{})}
	s.client = &http.Client{Transport: transport, Timeout: c.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if err := c.Store.lock(ctx); err != nil {
		cancel()
		return nil, err
	}
	defer c.Store.unlock()
	if ctx.Err() != nil {
		cancel()
		return nil, ctx.Err()
	}
	if !c.Store.filesOK() {
		cancel()
		return nil, ErrUnavailable
	}
	if c.Store.syncOwner != nil {
		cancel()
		return nil, ErrInUse
	}
	c.Store.syncOwner = s
	c.Store.invalidate()
	return s, nil
}

func syncCertificate(in tls.Certificate, domain, service string) (tls.Certificate, error) {
	if len(in.Certificate) < 1 || len(in.Certificate) > 8 || len(in.OCSPStaple) > 65536 || len(in.SignedCertificateTimestamps) > 16 {
		return tls.Certificate{}, ErrConfig
	}
	total := 0
	for _, der := range in.Certificate {
		total += len(der)
		if len(der) == 0 || len(der) > 65536 || total > 262144 {
			return tls.Certificate{}, ErrConfig
		}
	}
	var privateKey any
	switch key := in.PrivateKey.(type) {
	case *rsa.PrivateKey:
		if key == nil || key.N == nil || key.D == nil || key.D.Sign() <= 0 || key.D.BitLen() > 8192 || key.N.BitLen() < 2048 || key.N.BitLen() > 8192 || len(key.Primes) != 2 {
			return tls.Certificate{}, ErrConfig
		}
		copy := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E}, D: new(big.Int).Set(key.D)}
		for _, p := range key.Primes {
			if p == nil || p.Sign() <= 0 || p.BitLen() > 8192 {
				return tls.Certificate{}, ErrConfig
			}
			copy.Primes = append(copy.Primes, new(big.Int).Set(p))
		}
		if copy.Validate() != nil {
			return tls.Certificate{}, ErrConfig
		}
		privateKey = copy
	case *ecdsa.PrivateKey:
		if key == nil || key.D == nil || key.Curve != elliptic.P256() && key.Curve != elliptic.P384() && key.Curve != elliptic.P521() {
			return tls.Certificate{}, ErrConfig
		}
		if key.X == nil || key.Y == nil || key.X.Sign() < 0 || key.Y.Sign() < 0 || key.X.BitLen() > key.Curve.Params().BitSize || key.Y.BitLen() > key.Curve.Params().BitSize || key.D.Sign() <= 0 || key.D.Cmp(key.Curve.Params().N) >= 0 || !key.Curve.IsOnCurve(key.X, key.Y) {
			return tls.Certificate{}, ErrConfig
		}
		x, y := key.Curve.ScalarBaseMult(key.D.Bytes())
		if x.Cmp(key.X) != 0 || y.Cmp(key.Y) != 0 {
			return tls.Certificate{}, ErrConfig
		}
		privateKey = &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: key.Curve, X: new(big.Int).Set(key.X), Y: new(big.Int).Set(key.Y)}, D: new(big.Int).Set(key.D)}
	case ed25519.PrivateKey:
		if len(key) != ed25519.PrivateKeySize {
			return tls.Certificate{}, ErrConfig
		}
		privateKey = ed25519.PrivateKey(bytes.Clone(key))
	default:
		return tls.Certificate{}, ErrConfig
	}
	raw, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return tls.Certificate{}, ErrConfig
	}
	defer clear(raw)
	key, err := x509.ParsePKCS8PrivateKey(raw)
	if err != nil {
		return tls.Certificate{}, ErrConfig
	}
	out := tls.Certificate{PrivateKey: key}
	for _, der := range in.Certificate {
		out.Certificate = append(out.Certificate, bytes.Clone(der))
	}
	leaf, err := x509.ParseCertificate(out.Certificate[0])
	if err != nil || leaf.IsCA || leaf.NotAfter.Sub(leaf.NotBefore) > 24*time.Hour || len(leaf.URIs) != 1 {
		return tls.Certificate{}, ErrConfig
	}
	uri := leaf.URIs[0]
	prefix := "/service/" + service + "/instance/"
	if uri.Scheme != "spiffe" || uri.Host != domain || !strings.HasPrefix(uri.Path, prefix) || !syncID(strings.TrimPrefix(uri.Path, prefix), 128) || uri.String() != "spiffe://"+domain+uri.Path {
		return tls.Certificate{}, ErrConfig
	}
	out.Leaf = leaf
	// Fail construction for mismatched keys rather than deferring to a handshake.
	pub, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return tls.Certificate{}, ErrConfig
	}
	certKey, err := x509.MarshalPKIXPublicKey(out.PrivateKey.(crypto.Signer).Public())
	if err != nil || !bytes.Equal(pub, certKey) {
		return tls.Certificate{}, ErrConfig
	}
	return out, nil
}

func syncID(id string, max int) bool {
	if len(id) == 0 || len(id) > max {
		return false
	}
	for i, c := range []byte(id) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && strings.ContainsRune("._-", rune(c))) {
			return false
		}
	}
	return true
}

func (s *Synchronizer) notify() { close(s.changed); s.changed = make(chan struct{}) }

// Sync performs exactly one GET and durable Apply, without retry or redirects.
// Any attempt failure immediately invalidates user freshness and requires Full.
func (s *Synchronizer) Sync(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrConfig
	}
	s.mu.Lock()
	if s.closing || s.running || s.active {
		s.mu.Unlock()
		return ErrInUse
	}
	s.active = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.active = false; s.notify(); s.mu.Unlock() }()
	return s.attempt(ctx)
}

// Run attempts immediately and polls at start-to-start Interval, including after
// failures. There is one sequential attempt, no replacement workers/backlog.
// Parent cancellation ends Run; Shutdown is still required to release the store.
func (s *Synchronizer) Run(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrConfig
	}
	s.mu.Lock()
	if s.closing || s.running || s.active {
		s.mu.Unlock()
		return ErrInUse
	}
	s.running = true
	s.mu.Unlock()
	defer func() { s.store.invalidate(); s.mu.Lock(); s.running = false; s.notify(); s.mu.Unlock() }()
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.ctx.Done():
			return ErrUnavailable
		case <-timer.C:
		}
		start := time.Now()
		_ = s.attempt(ctx)
		// Overdue attempts never launch catch-up workers or concurrent I/O.
		wait := s.interval - time.Since(start)
		if wait < 0 {
			wait = 0
		}
		timer.Reset(wait)
	}
}

func (s *Synchronizer) attempt(parent context.Context) (err error) {
	defer func() {
		if err != nil {
			s.store.invalidate()
		}
	}()
	deadline := time.Now().Add(s.timeout)
	if s.expires.Before(deadline) {
		deadline = s.expires
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	// Invalidate at the actual deadline even if a transport's Close is blocked.
	// Join this bounded callback before releasing synchronization ownership.
	invalidated := make(chan struct{})
	invalidateOnCancel := context.AfterFunc(ctx, func() { s.store.invalidate(); close(invalidated) })
	defer func() {
		if !invalidateOnCancel() {
			<-invalidated
		}
	}()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	now := time.Now()
	if s.ctx.Err() != nil || ctx.Err() != nil || now.Before(s.notBefore) || !now.Before(s.expires) {
		return ErrUnavailable
	}
	position, err := s.store.Position(ctx)
	if err != nil {
		return ErrUnavailable
	}
	endpoint := s.endpoint
	query := url.Values{"scope": {"user"}}
	if !position.FullRequired {
		query.Set("cursor", strconv.FormatUint(position.Cursor, 10))
		query.Set("epoch", hex.EncodeToString(position.Epoch[:]))
	}
	endpoint.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return ErrUnavailable
	}
	request.Header.Set("X-Outgate-Deployment-Grant-ID", s.grant)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Cache-Control", "no-store")
	response, err := s.client.Do(request)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return ErrUnavailable
	}
	data, err := readSyncResponse(response)
	if err != nil {
		return ErrUnavailable
	}
	decoded, err := v1.DecodeUserRevocationsResponse(data)
	if err != nil || decoded.ServiceID != s.store.config.ServiceID || decoded.Scope != "user" || decoded.Epoch != hex.EncodeToString(position.Epoch[:]) || decoded.Gap || decoded.Full != position.FullRequired || !decoded.Full && uint64(decoded.BaseCursor) != position.Cursor {
		return ErrUnavailable
	}
	u := Update{Epoch: position.Epoch, Full: decoded.Full, BaseCursor: uint64(decoded.BaseCursor), Cursor: uint64(decoded.Cursor), ObservedAt: time.Unix(int64(decoded.ObservedAt), 0).UTC(), ValidUntil: time.Unix(int64(decoded.ValidUntil), 0).UTC()}
	now = time.Now()
	if ctx.Err() != nil || s.ctx.Err() != nil || !now.Before(s.expires) || u.ObservedAt.After(now) || !now.Before(u.ValidUntil) {
		return ErrUnavailable
	}
	for _, e := range decoded.Entries {
		u.Entries = append(u.Entries, Entry{Kind: e.Kind, Issuer: e.Issuer, Value: e.Value, ExpiresAt: time.Unix(int64(e.ExpiresAt), 0).UTC()})
	}
	// The store independently checks monotonic cursor/watermark, local clock,
	// completeness recovery state and quota, then atomically commits WAL/FULL.
	if err := s.store.apply(ctx, u, s); err != nil {
		return ErrUnavailable
	}
	if ctx.Err() != nil || s.ctx.Err() != nil || !time.Now().Before(s.expires) {
		return ErrUnavailable
	}
	return nil
}

func readSyncResponse(r *http.Response) (data []byte, err error) {
	if r == nil || r.Body == nil {
		return nil, ErrUnavailable
	}
	defer func() {
		if r.Body.Close() != nil {
			data = nil
			err = ErrUnavailable
		}
	}()
	if r.StatusCode != http.StatusOK || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || r.ContentLength > v1.MaxRevocationBytes || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Cache-Control")) != 1 || strings.ToLower(strings.TrimSpace(r.Header.Get("Cache-Control"))) != "no-store" {
		return nil, ErrUnavailable
	}
	media, params, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(params) != 0 {
		return nil, ErrUnavailable
	}
	data, err = io.ReadAll(io.LimitReader(r.Body, v1.MaxRevocationBytes+1))
	if err != nil || len(data) > v1.MaxRevocationBytes {
		return nil, ErrUnavailable
	}
	return data, nil
}

// Shutdown cancels attempts and waits for actual Run/HTTP/Apply cleanup. Timeout
// retains ownership and keeps user freshness closed; retry after cleanup is safe.
func (s *Synchronizer) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		return ErrConfig
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	if !s.closing {
		s.store.invalidate()
	}
	s.closing = true
	s.cancel()
	s.notify()
	for s.active || s.running {
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
		s.mu.Lock()
	}
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	s.transport.CloseIdleConnections()
	if err := s.store.lock(ctx); err != nil {
		return err
	}
	defer s.store.unlock()
	if s.store.syncOwner == s {
		s.store.syncOwner = nil
	}
	s.mu.Lock()
	s.closed = true
	s.notify()
	s.mu.Unlock()
	return nil
}
