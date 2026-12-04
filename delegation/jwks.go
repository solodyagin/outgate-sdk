package delegation

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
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
	"unicode"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

var (
	ErrJWKSUnavailable = errors.New("outgate: JWKS unavailable")
	ErrJWKSRateLimited = errors.New("outgate: JWKS refresh rate limited")
	ErrJWKSClosed      = errors.New("outgate: JWKS loader closed")
)

// JWKSConfig is trusted deployment input. URL never comes from a JWT jku/x5u.
// This fixed RS256 profile requires explicit roots and has no system-root/proxy,
// redirect, algorithm or transport fallback. TTL defaults to five minutes;
// Timeout defaults to two seconds. Both may only be tightened.
type JWKSConfig struct {
	URL          string
	Roots        *x509.CertPool
	TTL, Timeout time.Duration
}

// JWKSLoader owns one fixed-HTTPS source and its refresh gate. New performs no
// I/O and starts no workers. Load is synchronous, nonqueued and limited to one
// attempt per 30s across success, failure and cancellation. The verifier retains
// its own previously installed keys only until their original ValidUntil.
type JWKSLoader struct {
	endpoint        string
	client          *http.Client
	transport       *http.Transport
	ttl, timeout    time.Duration
	mu              sync.Mutex
	active, closing bool
	nextAttempt     time.Time
	cancel          context.CancelFunc
	changed         chan struct{}
}

func NewJWKSLoader(c JWKSConfig) (*JWKSLoader, error) {
	if c.TTL == 0 {
		c.TTL = 5 * time.Minute
	}
	if c.Timeout == 0 {
		c.Timeout = 2 * time.Second
	}
	if c.TTL <= 0 || c.TTL > 5*time.Minute || c.Timeout <= 0 || c.Timeout > 2*time.Second || c.Roots == nil || len(c.Roots.Subjects()) == 0 || !text(c.URL, 2048) || strings.ContainsFunc(c.URL, unicode.IsSpace) {
		return nil, ErrConfig
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(c.URL, "#\\") || u.RawPath != "" {
		return nil, ErrConfig
	}
	// Require a well-formed DNS/IP authority and an optional nonzero decimal port.
	if strings.Contains(u.Host, "%") {
		return nil, ErrConfig
	}
	authority := u.Host
	if strings.HasPrefix(authority, "[") {
		if net.ParseIP(u.Hostname()) == nil {
			return nil, ErrConfig
		}
		end := strings.IndexByte(authority, ']')
		if end < 0 || (len(authority) > end+1 && (!strings.HasPrefix(authority[end+1:], ":") || !jwksPort(authority[end+2:]))) {
			return nil, ErrConfig
		}
	} else if strings.Contains(authority, ":") {
		if strings.Count(authority, ":") != 1 || !jwksPort(u.Port()) {
			return nil, ErrConfig
		}
	}
	host := u.Hostname()
	if net.ParseIP(host) == nil {
		if len(host) > 253 {
			return nil, ErrConfig
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, ErrConfig
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
					return nil, ErrConfig
				}
			}
		}
	}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: c.Timeout}).DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: c.Roots.Clone(), ServerName: host, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true},
		TLSHandshakeTimeout: c.Timeout, ResponseHeaderTimeout: c.Timeout, MaxResponseHeaderBytes: 16 * 1024, DisableCompression: true, MaxConnsPerHost: 1, MaxIdleConns: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: 30 * time.Second, ForceAttemptHTTP2: true}
	return &JWKSLoader{endpoint: c.URL, client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, transport: transport, ttl: c.TTL, timeout: c.Timeout, changed: make(chan struct{})}, nil
}

func jwksPort(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0
}

// Load fetches a whole authenticated snapshot. Install it only for the issuer to
// which this configured source belongs. Errors never contain URLs, body or parser
// text and never extend a previously installed snapshot. No automatic retry or
// unknown-kid network request is performed by Verifier.Verify.
func (l *JWKSLoader) Load(parent context.Context) (snapshot KeySnapshot, err error) {
	if l == nil || parent == nil {
		return KeySnapshot{}, ErrConfig
	}
	l.mu.Lock()
	if l.closing {
		l.mu.Unlock()
		return KeySnapshot{}, ErrJWKSClosed
	}
	if parent.Err() != nil {
		l.mu.Unlock()
		return KeySnapshot{}, errors.Join(ErrJWKSUnavailable, parent.Err())
	}
	started := time.Now()
	if l.active || started.Before(l.nextAttempt) {
		l.mu.Unlock()
		return KeySnapshot{}, ErrJWKSRateLimited
	}
	ctx, cancel := context.WithTimeout(parent, l.timeout)
	l.active = true
	l.cancel = cancel
	l.nextAttempt = started.Add(30 * time.Second)
	l.mu.Unlock()
	defer func() {
		// Ownership remains occupied through actual HTTP body Close and parsing.
		defer cancel()
		l.mu.Lock()
		now := time.Now()
		deadline, _ := ctx.Deadline()
		// Check absolute time too: context timer delivery may be delayed.
		if recover() != nil || err != nil || l.closing || ctx.Err() != nil || now.Before(started) || !now.Before(deadline) || !now.Before(snapshot.ValidUntil) {
			snapshot = KeySnapshot{}
			err = ErrJWKSUnavailable
			if parent.Err() != nil {
				err = errors.Join(err, parent.Err())
			}
		}
		l.active = false
		l.cancel = nil
		close(l.changed)
		l.changed = make(chan struct{})
		l.mu.Unlock()
	}()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, l.endpoint, nil)
	if e != nil {
		return KeySnapshot{}, ErrJWKSUnavailable
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	req.Header.Set("Cache-Control", "no-cache")
	response, e := l.client.Do(req)
	if e != nil {
		return KeySnapshot{}, ErrJWKSUnavailable
	}
	data, until, e := readJWKS(response, started.Add(l.ttl))
	if e != nil {
		return KeySnapshot{}, ErrJWKSUnavailable
	}
	snapshot, e = decodeJWKS(data, started, until)
	return snapshot, e
}

func readJWKS(r *http.Response, until time.Time) (data []byte, expires time.Time, err error) {
	if r == nil || r.Body == nil {
		return nil, time.Time{}, ErrJWKSUnavailable
	}
	defer func() {
		if r.Body.Close() != nil {
			data = nil
			expires = time.Time{}
			err = ErrJWKSUnavailable
		}
	}()
	if r.StatusCode != http.StatusOK || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || r.ContentLength > v1.MaxControlBytes || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		return nil, time.Time{}, ErrJWKSUnavailable
	}
	media, params, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || (media != "application/json" && media != "application/jwk-set+json") || len(params) != 0 {
		return nil, time.Time{}, ErrJWKSUnavailable
	}
	now := time.Now()
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 0 {
			return nil, time.Time{}, ErrJWKSUnavailable
		}
		for _, cert := range chain {
			if cert == nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				return nil, time.Time{}, ErrJWKSUnavailable
			}
			if cert.NotAfter.Before(until) {
				until = cert.NotAfter
			}
		}
	}
	data, e = io.ReadAll(io.LimitReader(r.Body, v1.MaxControlBytes+1))
	if e != nil || len(data) == 0 || len(data) > v1.MaxControlBytes || len(r.Trailer) != 0 {
		return nil, time.Time{}, ErrJWKSUnavailable
	}
	return data, until, nil
}

func decodeJWKS(data []byte, loaded, until time.Time) (KeySnapshot, error) {
	bad := func() (KeySnapshot, error) { return KeySnapshot{}, ErrJWKSUnavailable }
	if v1.ValidateControlJSON(data) != nil {
		return bad()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return bad()
	}
	var entries []map[string]json.RawMessage
	if json.Unmarshal(fields["keys"], &entries) != nil || len(entries) < 1 || len(entries) > 32 {
		return bad()
	}
	keys := make(map[string]*rsa.PublicKey, len(entries))
	for _, entry := range entries {
		for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "oth"} {
			if _, present := entry[private]; present {
				return bad()
			}
		}
		var kty, id, n, e string
		for field, destination := range map[string]*string{"kty": &kty, "kid": &id, "n": &n, "e": &e} {
			if json.Unmarshal(entry[field], destination) != nil || *destination == "" {
				return bad()
			}
		}
		if kty != "RSA" || keys[id] != nil {
			return bad()
		}
		for field, expected := range map[string]string{"alg": "RS256", "use": "sig"} {
			if raw, present := entry[field]; present {
				var value string
				if json.Unmarshal(raw, &value) != nil || value != expected {
					return bad()
				}
			}
		}
		if raw, present := entry["key_ops"]; present {
			var ops []string
			if json.Unmarshal(raw, &ops) != nil || len(ops) != 1 || ops[0] != "verify" {
				return bad()
			}
		}
		modulus, ok := jwkUint(n, 1024)
		if !ok {
			return bad()
		}
		exponent, ok := jwkUint(e, 4)
		if !ok {
			return bad()
		}
		exp := uint64(0)
		for _, b := range exponent {
			exp = exp<<8 | uint64(b)
		}
		if exp > 2147483647 {
			return bad()
		}
		keys[id] = &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(exp)}
	}
	snapshot, err := copyKeys(KeySnapshot{Keys: keys, LoadedAt: loaded, ValidUntil: until})
	if err != nil {
		return bad()
	}
	return snapshot, nil
}

func jwkUint(encoded string, maximum int) ([]byte, bool) {
	if encoded == "" || base64.RawURLEncoding.DecodedLen(len(encoded)) > maximum {
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return b, err == nil && len(b) > 0 && b[0] != 0 && base64.RawURLEncoding.EncodeToString(b) == encoded
}

// Shutdown cancels native I/O and joins actual Load/Read/Close cleanup. A timed
// out wait retains ownership; no future Load starts, and late results fail closed.
func (l *JWKSLoader) Shutdown(ctx context.Context) error {
	if l == nil {
		return nil
	}
	if ctx == nil {
		return ErrConfig
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	l.mu.Lock()
	l.closing = true
	if l.cancel != nil {
		l.cancel()
	}
	for l.active {
		changed := l.changed
		l.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
		l.mu.Lock()
	}
	l.mu.Unlock()
	l.transport.CloseIdleConnections()
	return nil
}
