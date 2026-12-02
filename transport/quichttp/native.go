package quichttp

import (
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// nativeWriter binds cancellation to the exact transport stream without
// hijacking HTTP framing or transferring handler/body cleanup ownership.
type nativeWriter struct {
	http.ResponseWriter
	stream *quic.Stream
}

func (w *nativeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *nativeWriter) HTTPStream() (*http3.Stream, error) {
	return w.ResponseWriter.(http3.HTTPStreamer).HTTPStream()
}
func (w *nativeWriter) FlushError() error {
	return http.NewResponseController(w.ResponseWriter).Flush()
}
func (w *nativeWriter) Flush()                             { _ = http.NewResponseController(w.ResponseWriter).Flush() }
func (w *nativeWriter) SetReadDeadline(t time.Time) error  { return w.stream.SetReadDeadline(t) }
func (w *nativeWriter) SetWriteDeadline(t time.Time) error { return w.stream.SetWriteDeadline(t) }
func (w *nativeWriter) AbortStream() {
	w.stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	w.stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
}

// Keep quic-go's HTTP/3 parser and framing. Owning the accept loop gives the
// handler a native reset capability, which ResponseWriter deadlines lack.
func (s *Service) serveNative() error {
	raw, err := s.server.NewRawServerConn(s.conn)
	if err != nil {
		return err
	}
	var workers sync.WaitGroup
	defer workers.Wait()
	workers.Go(func() {
		var uni sync.WaitGroup
		defer uni.Wait()
		for {
			stream, err := s.conn.AcceptUniStream(s.conn.Context())
			if err != nil {
				return
			}
			uni.Go(func() { raw.HandleUnidirectionalStream(stream) })
		}
	})
	for {
		stream, err := s.conn.AcceptStream(s.conn.Context())
		if err != nil {
			return err
		}
		s.streams.Store(stream.StreamID(), stream)
		workers.Go(func() {
			defer s.streams.Delete(stream.StreamID())
			raw.HandleRequestStream(stream)
		})
	}
}
