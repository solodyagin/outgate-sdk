package quichttp

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

const websocketAuthority = "outgate-app-channel.invalid:443"
const websocketHandshakeTimeout = 10 * time.Second
const websocketCancelCode = quic.StreamErrorCode(http3.ErrCodeRequestCanceled)

// RoundTripWebSocket sends one authorized HTTP/1.1 upgrade on the registered
// reverse connection. The caller owns routing, security policy and the response
// body. A 101 body implements io.ReadWriteCloser and CloseWrite; other bodies
// carry an ordinary application response. No handshake is retried.
func (g *Gateway) RoundTripWebSocket(req *http.Request) (*http.Response, error) {
	return g.RoundTripWebSocketWithCompletion(req, nil)
}

// RoundTripWebSocketWithCompletion releases admission exactly once, on close,
// cancellation or both directions' EOF. completed must not block.
func (g *Gateway) RoundTripWebSocketWithCompletion(req *http.Request, completed func()) (*http.Response, error) {
	fail := func(err error) (*http.Response, error) {
		if req != nil && req.Body != nil {
			_ = req.Body.Close()
		}
		if completed != nil {
			completed()
		}
		return nil, err
	}
	if req == nil {
		return fail(ErrRequest)
	}
	if err := req.Context().Err(); err != nil {
		return fail(err)
	}
	if err := g.carrier.Err(); err != nil {
		return fail(err)
	}
	if _, err := headerPairs(req.Header, g.limits.MaxHeaderBytes, 0); err != nil {
		return fail(err)
	}
	forward := req.Clone(req.Context())
	for name := range forward.Header {
		if strings.EqualFold(name, requestIDHeader) {
			delete(forward.Header, name)
		}
	}
	if err := checkRequestMetadata(forward, g.limits, false, true); err != nil {
		return fail(err)
	}
	keys := forward.Header.Values("Sec-WebSocket-Key")
	if len(keys) != 1 {
		return fail(ErrRequest)
	}
	key, err := base64.StdEncoding.DecodeString(keys[0])
	if err != nil || len(key) != 16 {
		return fail(ErrRequest)
	}
	id, err := g.admit()
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithCancel(req.Context())
	stopConn := context.AfterFunc(g.client.Context(), cancel)
	release := func() {
		stopConn()
		cancel()
		<-g.slots
		if completed != nil {
			completed()
		}
	}
	handshake, stopHandshake := context.WithTimeout(ctx, websocketHandshakeTimeout)
	defer stopHandshake()
	stream, err := g.client.OpenRequestStream(handshake)
	if err != nil {
		release()
		return nil, err
	}
	channel := &webSocketChannel{stream: stream, release: release}
	context.AfterFunc(ctx, func() { _ = channel.Close() })
	response, err := g.webSocketHandshake(handshake, forward, stream, id, keys[0])
	if err != nil {
		_ = channel.Close()
		return nil, err
	}
	channel.body = response.Body
	channel.upgraded = response.StatusCode == http.StatusSwitchingProtocols
	response.Body = channel
	response.Request = req
	return response, nil
}

func (g *Gateway) webSocketHandshake(ctx context.Context, req *http.Request, stream *http3.RequestStream, id uint64, key string) (*http.Response, error) {
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		return nil, err
	}
	outer := &http.Request{Method: http.MethodConnect, Host: websocketAuthority, URL: &url.URL{Host: websocketAuthority},
		Header: http.Header{requestIDHeader: {strconv.FormatUint(id, 10)}, "User-Agent": {""}}}
	if err := stream.SendRequestHeader(outer); err != nil {
		return nil, err
	}
	response, err := stream.ReadResponse()
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("outgate: internal CONNECT returned HTTP %d", response.StatusCode)
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	writer := bufio.NewWriter(stream)
	if _, err := fmt.Fprintf(writer, "GET %s HTTP/1.1\r\nHost: %s\r\n", req.URL.RequestURI(), host); err != nil {
		return nil, err
	}
	if err := req.Header.Write(writer); err != nil {
		return nil, err
	}
	if _, err := writer.WriteString("\r\n"); err != nil {
		return nil, err
	}
	if err := writer.Flush(); err != nil {
		return nil, err
	}
	maxHeader := int64(g.limits.MaxHeaderBytes)
	limited := &io.LimitedReader{R: stream, N: maxHeader}
	reader := bufio.NewReader(limited)
	inner, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	pairs, err := headerPairs(inner.Header, g.limits.MaxHeaderBytes, 0)
	if err != nil || inner.ProtoMajor != 1 || inner.ProtoMinor != 1 {
		return nil, ErrRequest
	}
	if inner.StatusCode == http.StatusSwitchingProtocols {
		// RFC 6455 uses this digest to confirm the handshake key.
		digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := inner.Header.Values("Sec-WebSocket-Accept")
		if !v1.IsWebSocketUpgrade(pairs) || len(accept) != 1 || accept[0] != base64.StdEncoding.EncodeToString(digest[:]) ||
			inner.Header.Get("Content-Length") != "" || len(inner.TransferEncoding) != 0 ||
			!selectedWebSocketProtocol(req.Header, inner.Header) {
			return nil, ErrRequest
		}
		inner.Body = io.NopCloser(reader)
	} else if inner.StatusCode < 200 || inner.StatusCode > 599 {
		return nil, ErrRequest
	}
	limited.N = math.MaxInt64 // Keep bytes buffered with the handshake.
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return inner, nil
}

func selectedWebSocketProtocol(request, response http.Header) bool {
	selected := response.Values("Sec-WebSocket-Protocol")
	if len(selected) == 0 {
		return true
	}
	if len(selected) != 1 || selected[0] == "" {
		return false
	}
	for _, value := range request.Values("Sec-WebSocket-Protocol") {
		for protocol := range strings.SplitSeq(value, ",") {
			if selected[0] == strings.Trim(protocol, " \t") {
				return true
			}
		}
	}
	return false
}

type webSocketChannel struct {
	stream   *http3.RequestStream
	body     io.ReadCloser
	upgraded bool
	release  func()
	once     sync.Once
	readMu   sync.Mutex
	writeMu  sync.Mutex
	readEOF  atomic.Bool
	writeEOF atomic.Bool
}

func (c *webSocketChannel) Read(p []byte) (int, error) {
	c.readMu.Lock()
	n, err := c.body.Read(p)
	c.readMu.Unlock()
	if err != nil {
		c.readEOF.Store(true)
		if !c.upgraded || !errors.Is(err, io.EOF) || c.writeEOF.Load() {
			_ = c.Close()
		}
	}
	return n, err
}

func (c *webSocketChannel) Write(p []byte) (int, error) {
	if !c.upgraded {
		return 0, ErrRequest
	}
	c.writeMu.Lock()
	n, err := c.stream.Write(p)
	c.writeMu.Unlock()
	if err != nil {
		_ = c.Close()
	}
	return n, err
}

func (c *webSocketChannel) CloseWrite() error {
	c.writeMu.Lock()
	err := c.stream.Close()
	c.writeEOF.Store(true)
	c.writeMu.Unlock()
	if err != nil || c.readEOF.Load() {
		_ = c.Close()
	}
	return err
}

func (c *webSocketChannel) Close() error {
	release := false
	c.once.Do(func() {
		c.stream.CancelRead(websocketCancelCode)
		if !c.writeEOF.Load() {
			c.stream.CancelWrite(websocketCancelCode)
		}
		release = true
	})
	if release {
		c.release()
	}
	return nil
}
