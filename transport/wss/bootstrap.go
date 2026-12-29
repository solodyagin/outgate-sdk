// Package wss implements the WebSocket carrier for Outgate v1.
package wss

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

const (
	Subprotocol     = "outgate.tunnel.v1"
	registerTimeout = 10 * time.Second
	writeTimeout    = 10 * time.Second

	closeRejected = 4002
	closeProtocol = 4004
)

// Authenticate verifies the transport credential and certificate before 101.
// The trust policy should be the same one used by Authorize.
type Authenticate func(context.Context, tls.ConnectionState, string) error

// Authorize validates the precise registration and establishes its ownership.
// If registration has side effects, the caller must release them when Accept
// returns an error or when the accepted carrier closes.
type Authorize func(context.Context, tls.ConnectionState, string, v1.Register) (v1.RegisterAck, error)

type Rejection struct {
	Nack v1.RegisterNack
}

func (r *Rejection) Error() string { return "WSS registration rejected: " + r.Nack.Code }

// UpgradeError reports an HTTP refusal before WebSocket registration. It
// retains only the status code, never response headers or body.
type UpgradeError struct {
	StatusCode int
}

func (e *UpgradeError) Error() string {
	return "WSS upgrade rejected with HTTP status " + strconv.Itoa(e.StatusCode)
}

// HTTPStatusCode returns the HTTP status from the rejected Upgrade.
func (e *UpgradeError) HTTPStatusCode() int { return e.StatusCode }
func (e *UpgradeError) Unwrap() error       { return websocket.ErrBadHandshake }

// Dial opens a production WSS tunnel using TLS 1.3 and an explicit client
// certificate. The returned carrier belongs to the caller, independently of ctx.
// An HTTP refusal returns UpgradeError; a register_nack returns Rejection.
func Dial(ctx context.Context, endpoint string, config *tls.Config, credential string, register v1.Register) (*Carrier, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "wss" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery ||
		config == nil || config.InsecureSkipVerify || len(config.Certificates) == 0 && config.GetClientCertificate == nil ||
		!validCredential(credential) || register.Validate() != nil {
		return nil, v1.ErrProtocol
	}
	if u.Path == "" {
		u.Path = "/tunnel"
		endpoint = u.String()
	}
	config = config.Clone()
	config.MinVersion, config.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	config.NextProtos = []string{"http/1.1"}
	ctx, cancel := context.WithTimeout(ctx, registerTimeout)
	defer cancel()
	dialer := websocket.Dialer{TLSClientConfig: config, Subprotocols: []string{Subprotocol}, HandshakeTimeout: registerTimeout}
	conn, response, err := dialer.DialContext(ctx, endpoint, http.Header{"Authorization": {"Bearer " + credential}})
	if err != nil {
		if response != nil {
			if response.Body != nil {
				_ = response.Body.Close()
			}
			if errors.Is(err, websocket.ErrBadHandshake) && response.StatusCode >= http.StatusOK {
				return nil, &UpgradeError{StatusCode: response.StatusCode}
			}
		}
		return nil, err
	}
	fail := func(err error) (*Carrier, error) {
		closeConn(conn, closeProtocol, "protocol_error")
		return nil, err
	}
	if conn.Subprotocol() != Subprotocol || len(response.Header.Values("Sec-WebSocket-Extensions")) != 0 {
		return fail(v1.ErrProtocol)
	}
	disarm := bootstrapDeadline(ctx, conn)
	defer disarm()
	if err := writeJSON(conn, register, v1.MaxControlBytes); err != nil {
		return fail(err)
	}
	raw, err := readRegistration(conn)
	if err != nil {
		return fail(err)
	}
	var tag struct{ Type string }
	_ = json.Unmarshal(raw, &tag)
	if tag.Type == "register_nack" {
		nack, err := v1.DecodeRegisterNack(raw)
		if err != nil {
			return fail(err)
		}
		_ = conn.Close()
		return nil, &Rejection{Nack: nack}
	}
	ack, err := v1.DecodeRegisterAck(raw)
	if err != nil || validateAck(ack, register) != nil {
		return fail(v1.ErrProtocol)
	}
	if err := disarm(); err != nil {
		return fail(err)
	}
	return newCarrier(conn, register, ack), nil
}

// Accept handles an authenticated HTTP/1.1 upgrade at path. Its caller must
// configure the HTTPS listener to require and verify client certificates.
func Accept(w http.ResponseWriter, req *http.Request, path string, authenticate Authenticate, authorize Authorize) (*Carrier, error) {
	if path == "" {
		path = "/tunnel"
	}
	if req.URL.EscapedPath() != path || req.URL.RawQuery != "" || req.URL.ForceQuery {
		http.NotFound(w, req)
		return nil, v1.ErrProtocol
	}
	if req.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, v1.ErrProtocol
	}
	if req.ProtoMajor != 1 || req.ProtoMinor != 1 || req.ContentLength != 0 || len(req.TransferEncoding) != 0 ||
		len(req.Header.Values("Origin")) != 0 ||
		!websocket.IsWebSocketUpgrade(req) || !hasSubprotocol(req) {
		http.Error(w, "unsupported tunnel upgrade", http.StatusBadRequest)
		return nil, v1.ErrProtocol
	}
	ctx, cancel := context.WithTimeout(req.Context(), registerTimeout)
	defer cancel()
	values := req.Header.Values("Authorization")
	var credential string
	if len(values) == 1 {
		scheme, value, _ := strings.Cut(values[0], " ")
		if strings.EqualFold(scheme, "Bearer") {
			credential = value
		}
	}
	if req.TLS == nil || req.TLS.Version != tls.VersionTLS13 || len(req.TLS.VerifiedChains) == 0 ||
		!validCredential(credential) || authenticate == nil || authorize == nil || authenticate(ctx, *req.TLS, credential) != nil {
		http.Error(w, "unauthorized tunnel", http.StatusUnauthorized)
		return nil, v1.ErrProtocol
	}
	upgrader := websocket.Upgrader{Subprotocols: []string{Subprotocol}, HandshakeTimeout: registerTimeout}
	conn, err := upgrader.Upgrade(w, req, nil)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Carrier, error) {
		closeConn(conn, closeProtocol, "protocol_error")
		return nil, err
	}
	disarm := bootstrapDeadline(ctx, conn)
	defer disarm()
	raw, err := readRegistration(conn)
	if err != nil {
		return fail(err)
	}
	var version struct {
		Type  string `json:"type"`
		Major int    `json:"protocol_version"`
	}
	if json.Unmarshal(raw, &version) == nil && version.Type == "register" && version.Major > 0 && version.Major != v1.Major {
		return refuse(conn, v1.RegisterNack{Type: "register_nack", Code: "unsupported_protocol_version", Detail: "unsupported protocol version"})
	}
	register, err := v1.DecodeRegister(raw)
	if err != nil {
		return fail(err)
	}
	snapshot, _ := v1.DecodeRegister(raw)
	ack, err := authorize(ctx, *req.TLS, credential, register)
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	if err != nil {
		var rejection *Rejection
		if errors.As(err, &rejection) && rejection != nil && rejection.Nack.Validate() == nil {
			return refuse(conn, rejection.Nack)
		}
		return refuse(conn, v1.RegisterNack{Type: "register_nack", Code: "state_unavailable", Detail: "registration unavailable", Retryable: true})
	}
	if err := validateAck(ack, snapshot); err != nil {
		return fail(err)
	}
	if err := writeJSON(conn, ack, v1.MaxControlBytes); err != nil {
		return fail(err)
	}
	if err := disarm(); err != nil {
		return fail(err)
	}
	return newCarrier(conn, snapshot, ack), nil
}

func hasSubprotocol(req *http.Request) bool {
	return slices.Contains(websocket.Subprotocols(req), Subprotocol)
}

func validCredential(value string) bool {
	if len(value) == 0 || len(value) > v1.MaxCredentialBytes {
		return false
	}
	for _, c := range []byte(value) {
		if c <= 32 || c >= 127 || c == ',' {
			return false
		}
	}
	return true
}

func validateAck(ack v1.RegisterAck, register v1.Register) error {
	if v1.HasQUICQuiescentFence(ack) {
		return v1.ErrProtocol
	}
	return ack.ValidateForRegister(register, v1.RegisterAckValidationOptions{})
}

func bootstrapDeadline(ctx context.Context, conn *websocket.Conn) func() error {
	deadline, _ := ctx.Deadline()
	_ = conn.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return func() error {
		stop()
		if err := ctx.Err(); err != nil {
			return err
		}
		return conn.SetReadDeadline(time.Time{})
	}
}

func readRegistration(conn *websocket.Conn) ([]byte, error) {
	conn.SetReadLimit(v1.MaxControlBytes)
	kind, raw, err := conn.ReadMessage()
	if err != nil {
		return nil, err
	}
	if kind != websocket.TextMessage || v1.ValidateControlJSON(raw) != nil {
		return nil, v1.ErrProtocol
	}
	return raw, nil
}

func writeJSON(conn *websocket.Conn, message any, limit int) error {
	return writeJSONUntil(conn, message, limit, time.Now().Add(writeTimeout))
}

func writeJSONUntil(conn *websocket.Conn, message any, limit int, deadline time.Time) error {
	raw, err := json.Marshal(message)
	if err != nil || len(raw) > limit || v1.ValidateControlJSON(raw) != nil {
		return v1.ErrProtocol
	}
	return writeFrameUntil(conn, websocket.TextMessage, raw, deadline)
}

func refuse(conn *websocket.Conn, nack v1.RegisterNack) (*Carrier, error) {
	_ = writeJSON(conn, nack, v1.MaxControlBytes)
	closeConn(conn, closeRejected, nack.Code)
	return nil, &Rejection{Nack: nack}
}

func closeConn(conn *websocket.Conn, code int, reason string) {
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
	_ = conn.Close()
}
