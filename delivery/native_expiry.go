package delivery

import (
	"context"
	"net/http"
	"time"
)

type nativeDeadlines interface {
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// deadlineWriter checks capability without resetting a transport's existing
// deadlines. Limit wrapper traversal so malformed adapters fail closed.
func deadlineWriter(w http.ResponseWriter) (nativeDeadlines, bool) {
	for range 16 {
		if d, ok := w.(nativeDeadlines); ok {
			return d, true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil, false
		}
		w = u.Unwrap()
	}
	return nil, false
}

// watchNativeExpiry only tightens native I/O at cancellation. Joining its
// callback before returning prevents use of a ResponseWriter after its lifetime.
// Close/read ownership remains with the handler, even if cancellation aborts I/O.
func watchNativeExpiry(ctx context.Context, w nativeDeadlines) func() {
	done := make(chan struct{})
	expire := func() {
		defer close(done)
		if stream, ok := w.(interface{ AbortStream() }); ok {
			stream.AbortStream()
			return
		}
		past := time.Unix(1, 0)
		_ = w.SetReadDeadline(past)
		_ = w.SetWriteDeadline(past)
	}
	stop := context.AfterFunc(ctx, expire)
	return func() {
		if !stop() {
			<-done
		} else if ctx.Err() != nil {
			// A canceled handler may return before AfterFunc starts. Joining
			// cleanup must still apply expiry before the transport flushes.
			expire()
		}
	}
}
