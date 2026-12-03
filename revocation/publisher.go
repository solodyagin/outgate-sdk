package revocation

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math"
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

// ErrPublicationUncertain means the caller cannot infer whether a command
// committed. Preserve the exact operation key/payload; never manufacture a new
// command in response to this error. No URL, body or credential is included.
var ErrPublicationUncertain = errors.New("outgate: issuer publication outcome uncertain")

// PublicationError is a verified, bounded error document from the fixed mTLS
// endpoint. Only revision_conflict proves the committed key was absent and CAS
// failed. Even then refresh through a separately authorized revision provider and
// explicitly initiate a new command. No error triggers automatic retry.
type PublicationError struct {
	status int
	code   string
}

func (e *PublicationError) Error() string   { return "outgate: issuer publication rejected: " + e.code }
func (e *PublicationError) StatusCode() int { return e.status }
func (e *PublicationError) Code() string    { return e.code }

// PublisherConfig installs a fixed-authority service-mTLS command client. Epoch
// is independently provisioned, never learned/reset from a response. Credentials
// are static snapshots; rotation requires Shutdown and a fresh Publisher.
// This client owns no SQLite store and confers no issuer publication permission.
type PublisherConfig struct {
	Endpoint, TrustDomain, ServiceID, GrantID string
	Epoch                                     [32]byte
	ServerRoots                               *x509.CertPool
	Certificate                               tls.Certificate
	CredentialExpiresAt                       time.Time
	MaxActive                                 int           // required1…1000; nonblocking admission
	Timeout                                   time.Duration // default2s; may only be tightened
}

// Publisher performs explicit, single-attempt commands. It starts no worker and
// stores no operation history. The caller must durably retain ambiguous commands.
// Shutdown joins actual HTTP Read/Close, including after deadline/cancellation.
type Publisher struct {
	endpoint           string
	epoch, grant       string
	client             *http.Client
	transport          *http.Transport
	expires, notBefore time.Time
	timeout            time.Duration
	maxActive          int
	ctx                context.Context
	cancel             context.CancelFunc
	mu                 sync.Mutex
	active             int
	closing            bool
	changed            chan struct{}
}

func NewPublisher(ctx context.Context, c PublisherConfig) (*Publisher, error) {
	if ctx == nil || c.ServerRoots == nil || len(c.ServerRoots.Subjects()) == 0 || c.Epoch == [32]byte{} || !syncID(c.ServiceID, 64) || c.MaxActive < 1 || c.MaxActive > 1000 {
		return nil, ErrConfig
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if c.Timeout == 0 {
		c.Timeout = 2 * time.Second
	}
	if c.Timeout <= 0 || c.Timeout > 2*time.Second {
		return nil, ErrConfig
	}
	if len(c.Endpoint) < 1 || len(c.Endpoint) > 2048 || len(c.GrantID) < 22 || len(c.GrantID) > 128 || len(c.TrustDomain) == 0 || len(c.TrustDomain) > 253 || strings.ContainsAny(c.TrustDomain, ":/\\?#@%[] \t\r\n") {
		return nil, ErrConfig
	}
	endpoint, err := url.Parse(c.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.Hostname() == "" || endpoint.Opaque != "" || endpoint.User != nil || endpoint.Path != "/outgate/session-revocations" || endpoint.RawPath != "" || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" || endpoint.RawFragment != "" {
		return nil, ErrConfig
	}
	if port := endpoint.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, ErrConfig
		}
	}
	grant, err := base64.RawURLEncoding.Strict().DecodeString(c.GrantID)
	if err != nil || len(grant) < 16 || base64.RawURLEncoding.EncodeToString(grant) != c.GrantID {
		return nil, ErrConfig
	}
	certificate, err := syncCertificate(c.Certificate, c.TrustDomain, c.ServiceID)
	if err != nil {
		return nil, ErrConfig
	}
	now := time.Now()
	expiry := c.CredentialExpiresAt
	if expiry.IsZero() || !now.Before(expiry) || now.Before(certificate.Leaf.NotBefore) || !now.Before(certificate.Leaf.NotAfter) {
		return nil, ErrConfig
	}
	if certificate.Leaf.NotAfter.Before(expiry) {
		expiry = certificate.Leaf.NotAfter
	}
	// HTTP/1 only, fresh connections, non-rewindable nonempty body: no implicit
	// stale-connection or HTTP/2 stream retry, even with Idempotency-Key present.
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: c.ServerRoots.Clone(), Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: c.Timeout}).DialContext, TLSClientConfig: tlsConfig, TLSHandshakeTimeout: c.Timeout, ResponseHeaderTimeout: c.Timeout, MaxResponseHeaderBytes: 32768, DisableCompression: true, DisableKeepAlives: true, MaxConnsPerHost: c.MaxActive, MaxIdleConns: c.MaxActive, MaxIdleConnsPerHost: c.MaxActive, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	own, cancel := context.WithCancel(context.Background())
	p := &Publisher{endpoint: endpoint.String(), epoch: hex.EncodeToString(c.Epoch[:]), grant: c.GrantID, transport: transport, expires: expiry, notBefore: certificate.Leaf.NotBefore, timeout: c.Timeout, maxActive: c.MaxActive, ctx: own, cancel: cancel, changed: make(chan struct{})}
	p.client = &http.Client{Transport: transport, Timeout: c.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return p, nil
}

func publicationKeyCurrent(key string, now time.Time) bool {
	if v1.ValidateSessionRevocationKey(key) != nil {
		return false
	}
	// UUIDv7 begins with a 48-bit Unix millisecond timestamp. Syntax validation
	// bounds this conversion and excludes non-v7/variant/escaped/noncanonical keys.
	stamp, err := strconv.ParseUint(key[:8]+key[9:13], 16, 48)
	if err != nil {
		return false
	}
	created := time.UnixMilli(int64(stamp))
	return !created.After(now.Add(30*time.Second)) && !created.Before(now.Add(-30*24*time.Hour))
}

func (p *Publisher) notify() { close(p.changed); p.changed = make(chan struct{}) }

// Publish performs at most one POST for the exact caller-supplied key and body.
// Expired item retention is NOT rejected locally: an exact authenticated retry
// must be able to recover a committed receipt after the original item expired.
// ErrConfig/ErrInUse/ErrUnavailable before HTTP admission do not send a command.
// Any failure once HTTP is attempted is uncertain unless a complete bound receipt
// or a verified PublicationError is returned. The client never refreshes CAS,
// generates keys, chooses another issuer/audience or repeats an HTTP operation.
func (p *Publisher) Publish(parent context.Context, key string, command v1.SessionRevocationRequest) (v1.SessionRevocationReceipt, error) {
	if p == nil || p.client == nil || parent == nil {
		return v1.SessionRevocationReceipt{}, ErrConfig
	}
	started := time.Now().UTC()
	if command.Validate() != nil || command.Epoch != p.epoch || !publicationKeyCurrent(key, started) {
		return v1.SessionRevocationReceipt{}, ErrConfig
	}
	p.mu.Lock()
	if p.closing {
		p.mu.Unlock()
		return v1.SessionRevocationReceipt{}, ErrUnavailable
	}
	if p.active >= p.maxActive {
		p.mu.Unlock()
		return v1.SessionRevocationReceipt{}, ErrInUse
	}
	p.active++
	p.mu.Unlock()
	defer func() { p.mu.Lock(); p.active--; p.notify(); p.mu.Unlock() }()
	deadline := started.Add(p.timeout)
	if p.expires.Before(deadline) {
		deadline = p.expires
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	if !p.current(ctx, started, time.Now().UTC()) {
		return v1.SessionRevocationReceipt{}, ErrUnavailable
	}
	data, err := v1.EncodeSessionRevocationRequest(command)
	if err != nil {
		return v1.SessionRevocationReceipt{}, ErrConfig
	}
	upload := &publicationUpload{reader: bytes.NewReader(data), done: make(chan struct{})}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, upload)
	if err != nil {
		return v1.SessionRevocationReceipt{}, ErrConfig
	}
	request.ContentLength = int64(len(data))
	request.GetBody = nil
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("Idempotency-Key", key)
	request.Header.Set("X-Outgate-Deployment-Grant-ID", p.grant)
	if !p.current(ctx, started, time.Now().UTC()) || !publicationKeyCurrent(key, time.Now()) {
		return v1.SessionRevocationReceipt{}, ErrUnavailable
	}
	// net/http may close an upload asynchronously after RoundTrip returns.
	// Hold admission through its actual Close, never a synthetic early release.
	defer func() { <-upload.done }()
	response, err := p.client.Do(request)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return v1.SessionRevocationReceipt{}, ErrPublicationUncertain
	}
	raw, err := readPublicationResponse(response)
	<-upload.done
	if err != nil || !p.current(ctx, started, time.Now().UTC()) {
		return v1.SessionRevocationReceipt{}, ErrPublicationUncertain
	}
	if response.StatusCode != http.StatusOK {
		safe, err := v1.DecodeSessionRevocationError(raw)
		if err != nil || publicationStatus(safe.Code) != response.StatusCode {
			return v1.SessionRevocationReceipt{}, ErrPublicationUncertain
		}
		if response.StatusCode == 429 || response.StatusCode == 503 {
			if len(response.Header.Values("Retry-After")) != 1 || response.Header.Get("Retry-After") != "1" {
				return v1.SessionRevocationReceipt{}, ErrPublicationUncertain
			}
		}
		if response.StatusCode == 405 && (len(response.Header.Values("Allow")) != 1 || response.Header.Get("Allow") != "POST") {
			return v1.SessionRevocationReceipt{}, ErrPublicationUncertain
		}
		if !p.current(ctx, started, time.Now().UTC()) {
			return v1.SessionRevocationReceipt{}, ErrPublicationUncertain
		}
		return v1.SessionRevocationReceipt{}, &PublicationError{status: response.StatusCode, code: safe.Code}
	}
	receipt, err := v1.DecodeSessionRevocationReceipt(raw)
	if err != nil || receipt.OperationID != key || receipt.Epoch != p.epoch || uint64(command.ExpectedRevision) == math.MaxUint64 || receipt.Revision != command.ExpectedRevision+1 {
		return v1.SessionRevocationReceipt{}, ErrPublicationUncertain
	}
	if !p.current(ctx, started, time.Now().UTC()) {
		return v1.SessionRevocationReceipt{}, ErrPublicationUncertain
	}
	return receipt, nil
}

// A context timer can run late under scheduler pressure. Check absolute bounds
// as well as cancellation, including after body/upload cleanup and decoding.
func (p *Publisher) current(ctx context.Context, started, now time.Time) bool {
	deadline, ok := ctx.Deadline()
	return ok && ctx.Err() == nil && p.ctx.Err() == nil && !now.Before(started) && !now.Before(p.notBefore) && now.Before(deadline) && now.Before(p.expires)
}

func publicationStatus(code string) int {
	switch code {
	case "invalid_request":
		return 400
	case "unauthenticated":
		return 401
	case "forbidden":
		return 403
	case "epoch_mismatch", "revision_conflict", "operation_conflict", "operation_expired":
		return 409
	case "body_too_large":
		return 413
	case "unsupported_media_type":
		return 415
	case "method_not_allowed":
		return 405
	case "rate_limited":
		return 429
	case "unavailable":
		return 503
	default:
		return 0
	}
}

func readPublicationResponse(r *http.Response) (data []byte, err error) {
	if r == nil || r.Body == nil {
		return nil, ErrPublicationUncertain
	}
	defer func() {
		if r.Body.Close() != nil {
			data = nil
			err = ErrPublicationUncertain
		}
	}()
	if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || r.ContentLength > v1.MaxSessionRevocationBytes || len(r.Trailer) != 0 || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("ETag")) != 0 || len(r.Header.Values("Cache-Control")) != 1 || strings.ToLower(strings.TrimSpace(r.Header.Get("Cache-Control"))) != "no-store" {
		return nil, ErrPublicationUncertain
	}
	count, total := 0, 2
	for name, values := range r.Header {
		count += len(values)
		for _, value := range values {
			total += len(name) + len(value) + 4
		}
	}
	if count > 100 || total > 32768 {
		return nil, ErrPublicationUncertain
	}
	media, params, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(params) != 0 {
		return nil, ErrPublicationUncertain
	}
	var bounded [v1.MaxSessionRevocationBytes + 1]byte
	used, emptyReads := 0, 0
	for {
		n, readErr := r.Body.Read(bounded[used:])
		used += n
		if used > v1.MaxSessionRevocationBytes {
			return nil, ErrPublicationUncertain
		}
		if readErr != nil {
			// ErrUnexpectedEOF from HTTP framing is NOT a clean document EOF,
			// even if the bytes already contain syntactically complete JSON.
			if readErr != io.EOF {
				return nil, ErrPublicationUncertain
			}
			break
		}
		if n == 0 {
			emptyReads++
			if emptyReads >= 100 {
				return nil, ErrPublicationUncertain
			}
		} else {
			emptyReads = 0
		}
	}
	if len(r.Trailer) != 0 {
		return nil, ErrPublicationUncertain
	}
	return bounded[:used], nil
}

// Shutdown stops new admission, cancels owned attempts and joins actual HTTP
// cleanup. A timed-out shutdown retains live owners; retry after cleanup is safe.
func (p *Publisher) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil || p.cancel == nil {
		return ErrConfig
	}
	p.mu.Lock()
	p.closing = true
	p.cancel()
	p.notify()
	for p.active > 0 {
		changed := p.changed
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
		p.mu.Lock()
	}
	p.mu.Unlock()
	p.transport.CloseIdleConnections()
	return nil
}

// publicationUpload is a finite local reader; Close joins any in-progress Read.
// Transport alone signals done, so an asynchronous upload Close retains ownership.
type publicationUpload struct {
	mu     sync.Mutex
	reader *bytes.Reader
	done   chan struct{}
	closed bool
}

func (b *publicationUpload) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	return b.reader.Read(p)
}
func (b *publicationUpload) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		close(b.done)
	}
	return nil
}
