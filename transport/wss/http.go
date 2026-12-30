package wss

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/sessionstate"
)

func headersFromWire(fields []v1.Header) http.Header {
	headers := make(http.Header)
	for _, field := range fields {
		headers.Add(field[0], field[1])
	}
	return headers
}

func headersToWire(headers http.Header, maximum int) ([]v1.Header, error) {
	fields := make([]v1.Header, 0, min(256, len(headers)))
	size := 2
	for name, values := range headers {
		for _, value := range values {
			size += len(name) + len(value) + 4
			if len(fields) == 256 || size > maximum {
				return nil, v1.ErrProtocol
			}
			fields = append(fields, v1.Header{strings.ToLower(name), value})
		}
	}
	return fields, nil
}

func contentLength(headers http.Header, fallback int64) int64 {
	raw := headers.Get("Content-Length")
	if raw == "" {
		return fallback
	}
	length, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return fallback
	}
	return length
}

func (m *Mux) requestMetadata(req *http.Request) (string, string, http.Header, error) {
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.User != nil ||
		req.URL.Opaque != "" || req.URL.Fragment != "" || req.URL.RawFragment != "" ||
		(req.URL.RawPath != "" && req.URL.RawPath != req.URL.EscapedPath()) || len(req.Trailer) != 0 ||
		req.ContentLength < -1 {
		return "", "", nil, v1.ErrProtocol
	}
	limit := m.carrier.limits.MaxRawURIBytes
	if len(req.URL.Path) > limit || len(req.URL.RawPath) > limit || len(req.URL.RawQuery) > limit {
		return "", "", nil, v1.ErrProtocol
	}
	if _, err := headersToWire(req.Header, m.carrier.limits.MaxHeaderBytes); err != nil {
		return "", "", nil, err
	}
	headers := req.Header.Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	headers.Del("X-Tunnel-Request-Id")
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	return req.URL.RequestURI(), host, headers, nil
}

// ErrDrainingBeforeSend certifies that no part of the request was sent.
var ErrDrainingBeforeSend = errors.New("outgate: WSS draining before request start")

func (m *Mux) open(ctx context.Context, isWS bool, frame func(v1.U64) any) (*stream, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.local != sessionstate.Gateway {
		return nil, sessionstate.ErrState
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snapshot := m.state.Snapshot()
	if !isWS && snapshot.Phase == sessionstate.Draining && m.carrier.Err() == nil {
		return nil, ErrDrainingBeforeSend
	}
	id := snapshot.Streams.Opened + 1
	_, err := m.send(frame(v1.U64(id)))
	if errors.Is(err, sessionstate.ErrCapacity) {
		return nil, ErrBusy
	}
	if err != nil {
		return nil, err
	}
	st := m.newStream(ctx, id, isWS)
	st.inWindow = true
	context.AfterFunc(st.ctx, st.AbortStream)
	return st, nil
}

// RoundTrip forwards an ordinary HTTP request once over the registered tunnel.
func (m *Mux) RoundTrip(req *http.Request) (*http.Response, error) {
	response, err := m.RoundTripUnlessDraining(req)
	if err == ErrDrainingBeforeSend {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, sessionstate.ErrState
	}
	return response, err
}

// RoundTripUnlessDraining preserves the untouched request body only when returning
// ErrDrainingBeforeSend. The caller can then select a ready replica. On every
// other path it has the same ownership contract as RoundTrip.
func (m *Mux) RoundTripUnlessDraining(req *http.Request) (response *http.Response, err error) {
	body := io.ReadCloser(http.NoBody)
	if req != nil && req.Body != nil {
		body = req.Body
	}
	started := false
	defer func() {
		if !started && err != ErrDrainingBeforeSend {
			_ = body.Close()
		}
	}()
	uri, host, headers, err := m.requestMetadata(req)
	if err != nil {
		return nil, err
	}
	// net/http has already removed chunk framing from Body. WSS carries
	// decoded bytes with a separate end frame, so no transfer coding goes on wire.
	if codings := req.TransferEncoding; len(codings) != 0 &&
		(len(codings) != 1 || !strings.EqualFold(codings[0], "chunked") || req.ContentLength != -1 || body == http.NoBody) {
		return nil, v1.ErrProtocol
	}
	length := req.ContentLength
	if body == http.NoBody {
		length = 0
	} else if length == 0 {
		length = -1
	}
	if values := headers.Values("Content-Length"); len(values) != 0 && contentLength(headers, -2) != length {
		return nil, v1.ErrProtocol
	}
	if length >= 0 && headers.Get("Content-Length") == "" {
		headers.Set("Content-Length", strconv.FormatInt(length, 10))
	}
	fields, err := headersToWire(headers, m.carrier.limits.MaxHeaderBytes)
	if err != nil {
		return nil, err
	}
	st, err := m.open(req.Context(), false, func(id v1.U64) any {
		return v1.RequestStart{Type: "request_start", StreamID: id, Method: req.Method, Host: host, RawRequestURI: uri,
			Headers: fields, ResponseCredit: v1.U64(m.window)}
	})
	if err != nil {
		return nil, err
	}
	started = true
	if body == http.NoBody {
		_ = st.CloseWrite()
	} else {
		st.startUpload(body)
	}
	response, err = st.readResponse(req)
	if err != nil {
		st.AbortStream()
	}
	return response, err
}

func (st *stream) startUpload(body io.ReadCloser) {
	m := st.mux
	m.mu.Lock()
	ctx, stop := context.WithCancel(st.ctx)
	st.stopUpload = stop
	if st.outStopped {
		stop()
	}
	m.mu.Unlock()

	go func() {
		closeBody := sync.OnceFunc(func() { _ = body.Close() })
		disarm := context.AfterFunc(ctx, closeBody)
		defer func() {
			disarm()
			stop()
			closeBody()
		}()
		if ctx.Err() != nil {
			return
		}
		if _, err := io.Copy(st, body); err != nil {
			m.mu.Lock()
			if !st.outStopped && ctx.Err() == nil {
				m.abort(st, "request_stream_error")
			}
			m.mu.Unlock()
			return
		}
		_ = st.CloseWrite()
	}()
}

func (st *stream) readResponse(req *http.Request) (*http.Response, error) {
	st.mux.mu.Lock()
	defer st.mux.mu.Unlock()
	for st.response == nil {
		if st.err != nil {
			return nil, st.err
		}
		if err := st.wait(st.readDeadline); err != nil {
			return nil, err
		}
	}
	return responseFor(req, st.response, st), nil
}

func responseFor(req *http.Request, start *v1.ResponseStart, body io.ReadCloser) *http.Response {
	headers := headersFromWire(start.Headers)
	return &http.Response{
		Request: req, Status: fmt.Sprintf("%d %s", start.Status, http.StatusText(start.Status)), StatusCode: start.Status,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: headers, Body: body, ContentLength: contentLength(headers, -1),
	}
}

func (m *Mux) serveHTTP(st *stream, start v1.RequestStart) {
	target, err := url.ParseRequestURI(start.RawRequestURI)
	if err != nil {
		st.AbortStream()
		return
	}
	headers := headersFromWire(start.Headers)
	length := contentLength(headers, -1)
	body := io.ReadCloser(requestBody{st})
	if length == 0 {
		body = http.NoBody
	}
	tlsState := m.tlsState()
	request := (&http.Request{
		Method: start.Method, URL: target, Host: start.Host, RequestURI: start.RawRequestURI,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Body: body, Header: headers,
		ContentLength: length, TLS: &tlsState, RemoteAddr: st.RemoteAddr().String(),
	}).WithContext(st.ctx)
	writer := &responseWriter{st: st, header: make(http.Header), head: start.Method == http.MethodHead}
	defer func() {
		if recover() != nil {
			st.AbortStream()
		}
	}()
	m.handler.ServeHTTP(writer, request)
	writer.WriteHeader(http.StatusOK)
	_ = st.CloseWrite()
	if err := body.Close(); err != nil && m.carrier.Err() == nil {
		m.carrier.Abort()
	}
}

type requestBody struct{ *stream }

func (b requestBody) Close() error {
	m := b.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	if b.inEnded && b.input.Len() == 0 {
		return nil
	}
	return m.stopRequest(b.stream)
}

type responseWriter struct {
	st     *stream
	header http.Header
	status int
	head   bool
	err    error
}

func (w *responseWriter) Header() http.Header { return w.header }

func (w *responseWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	fields, err := headersToWire(w.header, w.st.mux.carrier.limits.MaxHeaderBytes)
	if err == nil {
		_, err = w.st.mux.Send(v1.ResponseStart{Type: "response_start", StreamID: v1.U64(w.st.id), Status: status, Headers: fields})
	}
	if err != nil {
		w.st.AbortStream()
	}
	w.err = err
}

func (w *responseWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if w.err != nil {
		return 0, w.err
	}
	if w.head {
		return len(p), nil
	}
	if w.status == http.StatusNoContent || w.status == http.StatusNotModified {
		return 0, http.ErrBodyNotAllowed
	}
	return w.st.Write(p)
}

func (w *responseWriter) Flush() { w.WriteHeader(http.StatusOK) }
func (w *responseWriter) SetReadDeadline(deadline time.Time) error {
	return w.st.SetReadDeadline(deadline)
}
func (w *responseWriter) SetWriteDeadline(deadline time.Time) error {
	return w.st.SetWriteDeadline(deadline)
}
