package wss

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

const appHandshakeTimeout = 10 * time.Second

func (m *Mux) tlsState() tls.ConnectionState {
	if conn, ok := m.carrier.conn.NetConn().(*tls.Conn); ok {
		return conn.ConnectionState()
	}
	return tls.ConnectionState{}
}

// RoundTripWebSocket forwards a single application upgrade on the tunnel. A
// 101 body implements io.ReadWriteCloser and CloseWrite.
func (m *Mux) RoundTripWebSocket(req *http.Request) (*http.Response, error) {
	uri, host, headers, err := m.requestMetadata(req)
	if err != nil || (req.Body != nil && req.Body != http.NoBody) || req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
		if req != nil && req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, v1.ErrProtocol
	}
	fields, err := headersToWire(headers, m.carrier.limits.MaxHeaderBytes)
	keys := headers.Values("Sec-WebSocket-Key")
	if err != nil || !v1.IsWebSocketUpgrade(fields) || len(keys) != 1 {
		return nil, v1.ErrProtocol
	}
	key, err := base64.StdEncoding.DecodeString(keys[0])
	if err != nil || len(key) != 16 {
		return nil, v1.ErrProtocol
	}
	st, err := m.open(req.Context(), true, func(id v1.U64) any {
		return v1.WebSocketOpen{Type: "websocket_open", StreamID: id, Method: req.Method,
			RawRequestURI: uri, Host: host, Headers: fields, FromHandlerCredit: v1.U64(m.window)}
	})
	if err != nil {
		return nil, err
	}
	response, err := m.upgrade(req, st, uri, host, headers, keys[0])
	if err != nil {
		st.AbortStream()
	}
	return response, err
}

func (m *Mux) upgrade(req *http.Request, st *stream, uri, host string, headers http.Header, key string) (*http.Response, error) {
	deadline := time.Now().Add(appHandshakeTimeout)
	if bound, ok := req.Context().Deadline(); ok && bound.Before(deadline) {
		deadline = bound
	}
	_ = st.SetDeadline(deadline)
	defer st.SetDeadline(time.Time{})
	m.mu.Lock()
	for !st.acknowledged && st.response == nil {
		if st.err != nil {
			m.mu.Unlock()
			return nil, st.err
		}
		if err := st.wait(deadline); err != nil {
			m.mu.Unlock()
			return nil, err
		}
	}
	refusal := st.response
	m.mu.Unlock()
	if refusal != nil {
		return responseFor(req, refusal, st), nil
	}
	var wire strings.Builder
	if _, err := fmt.Fprintf(&wire, "GET %s HTTP/1.1\r\nHost: %s\r\n", uri, host); err != nil {
		return nil, err
	}
	if err := headers.Write(&wire); err != nil {
		return nil, err
	}
	wire.WriteString("\r\n")
	if _, err := io.WriteString(st, wire.String()); err != nil {
		return nil, err
	}
	limited := &io.LimitedReader{R: st, N: int64(m.carrier.limits.MaxHeaderBytes)}
	reader := bufio.NewReader(limited)
	response, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	fields, err := headersToWire(response.Header, m.carrier.limits.MaxHeaderBytes)
	if err != nil || response.ProtoMajor != 1 || response.ProtoMinor != 1 {
		return nil, v1.ErrProtocol
	}
	if response.StatusCode == http.StatusSwitchingProtocols {
		digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := response.Header.Values("Sec-WebSocket-Accept")
		if !v1.IsWebSocketUpgrade(fields) || len(accept) != 1 || accept[0] != base64.StdEncoding.EncodeToString(digest[:]) ||
			response.Header.Get("Content-Length") != "" || len(response.TransferEncoding) != 0 || !selectedProtocol(headers, response.Header) {
			return nil, v1.ErrProtocol
		}
		response.Body = &upgradedConn{stream: st, reader: reader}
	} else {
		if response.StatusCode < 200 || response.StatusCode > 599 {
			return nil, v1.ErrProtocol
		}
		_ = st.CloseWrite()
		response.Body = &refusalBody{reader: response.Body, stream: st}
	}
	limited.N = math.MaxInt64
	return response, nil
}

func selectedProtocol(request, response http.Header) bool {
	got := response.Values("Sec-WebSocket-Protocol")
	if len(got) == 0 {
		return true
	}
	if len(got) != 1 || got[0] == "" || strings.Contains(got[0], ",") {
		return false
	}
	for _, list := range request.Values("Sec-WebSocket-Protocol") {
		for item := range strings.SplitSeq(list, ",") {
			if strings.TrimSpace(item) == got[0] {
				return true
			}
		}
	}
	return false
}

type upgradedConn struct {
	*stream
	reader *bufio.Reader
}

func (c *upgradedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

type refusalBody struct {
	reader io.ReadCloser
	stream *stream
}

func (b *refusalBody) Read(p []byte) (int, error) { return b.reader.Read(p) }
func (b *refusalBody) Close() error {
	_ = b.stream.Close()
	return b.reader.Close()
}

func (m *Mux) serveWebSocket(st *stream, open v1.WebSocketOpen) {
	m.mu.Lock()
	st.inWindow = true
	_, err := m.send(v1.WebSocketOpenAck{
		Type: "websocket_open_ack", StreamID: open.StreamID, ToHandlerCredit: v1.U64(m.window),
	})
	m.mu.Unlock()
	if err != nil {
		st.AbortStream()
		return
	}
	listener := &singleConnListener{stream: st}
	tlsState := m.tlsState()
	httpDone := make(chan http.ConnState, 1)
	handlerDone := make(chan struct{})
	server := &http.Server{
		MaxHeaderBytes:    m.carrier.limits.MaxHeaderBytes,
		ReadHeaderTimeout: appHandshakeTimeout,
		WriteTimeout:      appHandshakeTimeout,
		BaseContext:       func(net.Listener) context.Context { return st.ctx },
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				httpDone <- state
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			defer close(handlerDone)
			headers := headersFromWire(open.Headers)
			headers.Del("Content-Length")
			req.Header.Del("Content-Length")
			if req.Method != open.Method || req.Host != open.Host || req.RequestURI != open.RawRequestURI ||
				req.ProtoMajor != 1 || req.ProtoMinor != 1 || req.ContentLength != 0 || len(req.TransferEncoding) != 0 ||
				!headersMatch(headers, req.Header) {
				st.AbortStream()
				return
			}
			req.TLS = &tlsState
			m.handler.ServeHTTP(w, req)
		}),
	}
	server.SetKeepAlivesEnabled(false)
	_ = server.Serve(listener)
	if <-httpDone == http.StateHijacked {
		<-handlerDone
	}
}

func headersMatch(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for name, values := range a {
		other, ok := b[name]
		if !ok || len(values) != len(other) {
			return false
		}
		for i, value := range values {
			if value != other[i] {
				return false
			}
		}
	}
	return true
}

type singleConnListener struct {
	stream *stream
	used   bool
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if !l.used {
		l.used = true
		return &httpStreamConn{stream: l.stream}, nil
	}
	<-l.stream.ctx.Done()
	return nil, net.ErrClosed
}

func (l *singleConnListener) Addr() net.Addr { return l.stream.LocalAddr() }
func (l *singleConnListener) Close() error   { return nil }

// A normal HTTP server close writes EOF. Aborting an upgraded connection is
// explicit and interrupts both directions.
type httpStreamConn struct{ *stream }

func (c *httpStreamConn) Close() error {
	err := c.CloseWrite()
	if errors.Is(err, context.Canceled) {
		return nil
	}
	go func() {
		if _, err := io.Copy(io.Discard, c.stream); err != nil {
			c.AbortStream()
		}
		c.stop()
	}()
	return err
}
