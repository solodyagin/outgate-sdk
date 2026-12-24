package delivery

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

func responseHijacker(w http.ResponseWriter) http.Hijacker {
	for range 16 {
		if hijacker, ok := w.(http.Hijacker); ok {
			return hijacker
		}
		wrapper, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		w = wrapper.Unwrap()
	}
	return nil
}

func servePublicWebSocket(w http.ResponseWriter, r *http.Request, next http.Handler, native nativeDeadlines, hijacker http.Hijacker, valid func() bool, cancel context.CancelCauseFunc) {
	ws := &webSocketWriter{ResponseWriter: w, ctx: r.Context(), hijacker: hijacker, valid: valid, cancel: cancel}
	stopExpiry := watchExpiry(r.Context(), func() { ws.expire(native) })
	defer stopExpiry()
	// A panic after Hijack must close the connection. net/http no longer owns it.
	defer func() {
		if ws.conn != nil {
			_ = ws.conn.Close()
		}
	}()
	next.ServeHTTP(ws, r)
	if ws.conn != nil {
		// Keep the HTTP owner and renewal reservation alive after the application
		// returns. Cancellation closes the connection and unblocks this wait.
		<-ws.conn.done
	}
}

type webSocketWriter struct {
	http.ResponseWriter
	ctx      context.Context
	hijacker http.Hijacker
	valid    func() bool
	cancel   context.CancelCauseFunc

	mu   sync.Mutex // serializes handoff with the expiry callback
	conn *webSocketConn
}

func (w *webSocketWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.ctx.Err() != nil || !w.valid() {
		return nil, nil, ErrUnavailable
	}
	raw, buffered, err := w.hijacker.Hijack()
	if err != nil {
		return nil, nil, err
	}
	conn := &webSocketConn{Conn: raw, done: make(chan struct{}), cancel: w.cancel}
	w.mu.Lock()
	w.conn = conn
	w.mu.Unlock()
	// Expiry may have acted on the HTTP writer while Hijack was acquiring
	// the connection. Hijack can clear those deadlines, so check again.
	if w.ctx.Err() != nil || !w.valid() {
		conn.expire()
		return nil, nil, ErrUnavailable
	}
	if err := buffered.Flush(); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	// Preserve bytes already read by the HTTP server. Subsequent buffered
	// reads and writes use the same managed connection as direct I/O.
	pending := buffered.Reader.Buffered()
	reader := bufio.NewReaderSize(io.MultiReader(io.LimitReader(buffered.Reader, int64(pending)), conn), buffered.Reader.Size())
	if _, err := reader.Peek(pending); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	rw := bufio.NewReadWriter(reader, bufio.NewWriterSize(conn, buffered.Writer.Size()))
	return conn, rw, nil
}

func (w *webSocketWriter) expire(native nativeDeadlines) {
	w.mu.Lock()
	conn := w.conn
	if conn == nil {
		expireDeadlines(native)
	}
	w.mu.Unlock()
	if conn != nil {
		conn.expire()
	}
}

type webSocketConn struct {
	net.Conn
	done     chan struct{}
	cancel   context.CancelCauseFunc
	once     sync.Once
	closeErr error
}

func (c *webSocketConn) Close() error {
	c.once.Do(func() {
		defer close(c.done)
		c.closeErr = c.Conn.Close()
		c.cancel(nil)
	})
	return c.closeErr
}

func (c *webSocketConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.closeOnError(err)
	return n, err
}

func (c *webSocketConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.closeOnError(err)
	return n, err
}

func (c *webSocketConn) closeOnError(err error) {
	if _, stream := c.Conn.(interface{ AbortStream() }); stream && errors.Is(err, io.EOF) {
		return // CONNECT FIN closes just this direction.
	}
	var netErr net.Error
	if err != nil && !(errors.As(err, &netErr) && netErr.Timeout()) {
		c.expire()
	}
}

func (c *webSocketConn) expire() {
	if stream, ok := c.Conn.(interface{ AbortStream() }); ok {
		stream.AbortStream()
	} else {
		_ = c.Conn.SetDeadline(time.Unix(1, 0))
	}
	_ = c.Close()
}
