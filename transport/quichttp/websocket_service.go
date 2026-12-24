package quichttp

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/quic-go/quic-go/http3"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

func isWebSocketConnect(req *http.Request) bool {
	return req.Proto == "HTTP/3.0" && req.Host == websocketAuthority && req.RequestURI == websocketAuthority &&
		req.URL != nil && req.URL.Host == websocketAuthority && req.URL.Scheme == "" && req.URL.Path == "" &&
		len(req.Header) == 1 && len(req.Header.Values(requestIDHeader)) == 1
}

func serveWebSocketConnect(w *nativeWriter, outer *http.Request, handler http.Handler, limits v1.RegisterAckLimits, local, remote net.Addr) {
	w.WriteHeader(http.StatusOK)
	stream, err := w.HTTPStream()
	if err != nil {
		w.AbortStream()
		return
	}
	conn := &virtualWebSocketConn{Stream: stream, local: local, remote: remote, done: make(chan struct{})}
	defer conn.Close()
	stop := context.AfterFunc(outer.Context(), conn.AbortStream)
	defer stop()

	// The HTTP parser and Hijacker run against the one QUIC stream. This
	// listener never binds an address or reads outside the registered tunnel.
	listener := &singleWebSocketListener{conn: conn}
	httpDone := make(chan http.ConnState, 1)
	handlerDone := make(chan struct{})
	server := &http.Server{
		MaxHeaderBytes:    limits.MaxHeaderBytes,
		ReadHeaderTimeout: websocketHandshakeTimeout,
		WriteTimeout:      websocketHandshakeTimeout,
		BaseContext:       func(net.Listener) context.Context { return outer.Context() },
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				httpDone <- state
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			defer close(handlerDone)
			defer func() {
				if recover() != nil {
					conn.AbortStream()
					panic(http.ErrAbortHandler)
				}
			}()
			if checkRequestMetadata(req, limits, true, true) != nil {
				http.Error(w, "invalid WebSocket handshake", http.StatusBadRequest)
				return
			}
			// The inner request parsed by net/http inherits the authenticated
			// carrier peer. Application HTTP fields cannot supply that state.
			req.TLS = outer.TLS
			for name := range req.Header {
				if strings.EqualFold(name, requestIDHeader) {
					delete(req.Header, name)
				}
			}
			handler.ServeHTTP(w, req)
		}),
	}
	server.SetKeepAlivesEnabled(false)
	_ = server.Serve(listener)
	if <-httpDone == http.StateHijacked {
		// net/http no longer owns this connection or handler. Keep the native
		// admission lease until the application and both directions are done.
		<-handlerDone
	}
}

type virtualWebSocketConn struct {
	*http3.Stream
	local, remote net.Addr
	done          chan struct{}
	readMu        sync.Mutex
	writeMu       sync.Mutex
	once          sync.Once
	err           error
}

func (c *virtualWebSocketConn) LocalAddr() net.Addr  { return c.local }
func (c *virtualWebSocketConn) RemoteAddr() net.Addr { return c.remote }

func (c *virtualWebSocketConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.Stream.Read(p)
}

func (c *virtualWebSocketConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.Stream.Write(p)
}

func (c *virtualWebSocketConn) Close() error {
	c.once.Do(func() {
		defer close(c.done)
		if c.writeMu.TryLock() {
			c.err = c.Stream.Close()
			c.writeMu.Unlock()
		} else {
			// Quic-go's graceful send close cannot race with a write. A
			// net.Conn close must still interrupt a blocked concurrent writer.
			c.CancelWrite(websocketCancelCode)
		}
		c.CancelRead(websocketCancelCode)
	})
	return c.err
}

func (c *virtualWebSocketConn) AbortStream() {
	c.once.Do(func() {
		defer close(c.done)
		c.CancelRead(websocketCancelCode)
		c.CancelWrite(websocketCancelCode)
	})
}

type singleWebSocketListener struct {
	conn     *virtualWebSocketConn
	accepted bool
}

func (l *singleWebSocketListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}
	<-l.conn.done
	return nil, net.ErrClosed
}

func (l *singleWebSocketListener) Addr() net.Addr { return l.conn.LocalAddr() }
func (l *singleWebSocketListener) Close() error   { return l.conn.Close() }
