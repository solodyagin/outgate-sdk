package wss

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-sdk/wssstate"
)

var ErrBusy = errors.New("outgate: WSS stream capacity exhausted")

type Mux struct {
	*Session
	window      int
	streams     map[uint64]*stream
	cancelID    v1.U64
	handler     http.Handler
	workers     sync.WaitGroup
	workerSlots chan struct{}
	unregister  chan v1.U64
	commandID   v1.U64
}

func NewMux(carrier *Carrier, local sessionstate.Role, securityDeadline time.Time, handler http.Handler) (*Mux, error) {
	if (local == sessionstate.Service) != (handler != nil) {
		return nil, sessionstate.ErrState
	}
	session, err := newSession(carrier, local, securityDeadline)
	if err != nil {
		return nil, err
	}
	limits := carrier.limits
	fixed := int(session.state.Snapshot().ReservedBytes)
	window := min(limits.InitialWindowBytes, (limits.BufferBytes-fixed-4*limits.MaxControlBytes)/(4*limits.MaxInflight))
	if window < 1 {
		return nil, sessionstate.ErrCapacity
	}
	m := &Mux{Session: session, window: window, streams: make(map[uint64]*stream), handler: handler, unregister: make(chan v1.U64, 1), workerSlots: make(chan struct{}, limits.MaxInflight)}
	session.receive, session.frameSent, session.closed = m.incoming, m.outgoing, m.clear
	go session.run()
	return m, nil
}

type stream struct {
	mux        *Mux
	id         uint64
	ctx        context.Context
	stop       context.CancelFunc
	stopUpload context.CancelFunc
	wake       chan struct{}

	inKind, outKind                 v1.ChunkKind
	input                           bytes.Buffer
	err                             error
	inEnded, outEnded, acknowledged bool
	inStopped, outStopped           bool
	inWindow                        bool
	updating                        uint64
	credit, sent                    uint64
	response                        *v1.ResponseStart
	readDeadline, writeDeadline     time.Time
}

func (m *Mux) newStream(ctx context.Context, id uint64, ws bool) *stream {
	ctx, stop := context.WithCancel(ctx)
	st := &stream{mux: m, id: id, ctx: ctx, stop: stop, wake: make(chan struct{})}
	st.outKind, st.inKind = v1.RequestBody, v1.ResponseBody
	if m.local == sessionstate.Service {
		st.outKind, st.inKind = v1.ResponseBody, v1.RequestBody
	}
	if ws {
		st.inKind += 2
		st.outKind += 2
	}
	m.streams[id] = st
	return st
}

func streamID(message any) uint64 {
	switch v := message.(type) {
	case v1.RequestStart:
		return uint64(v.StreamID)
	case v1.RequestEnd:
		return uint64(v.StreamID)
	case v1.ResponseStart:
		return uint64(v.StreamID)
	case v1.ResponseEnd:
		return uint64(v.StreamID)
	case v1.WebSocketOpen:
		return uint64(v.StreamID)
	case v1.WebSocketOpenAck:
		return uint64(v.StreamID)
	case v1.WebSocketEnd:
		return uint64(v.StreamID)
	case v1.WindowUpdate:
		return uint64(v.StreamID)
	case v1.Chunk:
		return v.StreamID
	case v1.Cancel:
		return uint64(v.StreamID)
	case v1.CancelAck:
		return uint64(v.StreamID)
	default:
		return 0
	}
}

func direction(kind v1.ChunkKind) string {
	switch kind {
	case v1.RequestBody:
		return "request_body"
	case v1.ResponseBody:
		return "response_body"
	case v1.WebSocketToHandler:
		return "websocket_to_handler"
	default:
		return "websocket_from_handler"
	}
}

func (m *Mux) incoming(message any, effect wssstate.Effect) {
	id := streamID(message)
	switch v := message.(type) {
	case v1.Unregister:
		m.unregister <- v.CommandID
		return
	case v1.RequestStart:
		st := m.newStream(context.Background(), id, false)
		st.credit = uint64(v.ResponseCredit)
		m.dispatch(st, false, func() { m.serveHTTP(st, v) })
		return
	case v1.WebSocketOpen:
		st := m.newStream(context.Background(), id, true)
		st.credit = uint64(v.FromHandlerCredit)
		m.dispatch(st, true, func() { m.serveWebSocket(st, v) })
		return
	}
	st := m.streams[id]
	if st == nil {
		return
	}
	st.apply(effect)
	if !effect.Discard {
		switch v := message.(type) {
		case v1.Chunk:
			_, _ = st.input.Write(v.Payload)
		case v1.RequestEnd, v1.ResponseEnd, v1.WebSocketEnd:
			st.inEnded = true
		case v1.WindowUpdate:
			st.credit += uint64(v.Credit)
		case v1.ResponseStart:
			st.response = &v
			if st.inKind == v1.WebSocketFromHandler {
				st.inKind = v1.ResponseBody
				st.outEnded = true
			}
		case v1.WebSocketOpenAck:
			st.acknowledged = true
			st.credit = uint64(v.ToHandlerCredit)
		}
	}
	st.signal()
	if effect.StopScope != "" && !isCancellation(message) {
		m.abort(st, "body_length_mismatch")
	}
}

func (m *Mux) dispatch(st *stream, websocket bool, handler func()) {
	select {
	case m.workerSlots <- struct{}{}:
		m.workers.Go(func() {
			defer func() { <-m.workerSlots }()
			handler()
		})
	default:
		id := v1.U64(st.id)
		_, err := m.send(v1.ResponseStart{Type: "response_start", StreamID: id, Status: http.StatusTooManyRequests, Headers: []v1.Header{}})
		if err == nil {
			_, err = m.send(v1.ResponseEnd{Type: "response_end", StreamID: id})
		}
		if err == nil && !websocket {
			err = m.stopRequest(st)
		}
		if err != nil {
			m.carrier.Abort()
		}
	}
}

func (m *Mux) stopRequest(st *stream) error {
	if m.streams[st.id] != st || st.inStopped {
		return nil
	}
	m.cancelID++
	_, err := m.send(v1.Cancel{Type: "cancel", StreamID: v1.U64(st.id), CancelID: m.cancelID,
		Scope: "request_body", Code: "response_complete"})
	return err
}

func isCancellation(message any) bool {
	_, ok := message.(v1.Cancel)
	return ok
}

func (m *Mux) outgoing(message any, effect wssstate.Effect) {
	if st := m.streams[streamID(message)]; st != nil {
		st.apply(effect)
	}
}

func (st *stream) apply(effect wssstate.Effect) {
	if effect.StopScope == "all" || effect.StopScope == direction(st.inKind) {
		st.inStopped = true
		st.input = bytes.Buffer{}
	}
	if effect.StopScope == "all" || effect.StopScope == direction(st.outKind) {
		st.outStopped = true
		if st.stopUpload != nil {
			st.stopUpload()
		}
	}
	if st.inStopped && st.outStopped {
		st.err = context.Canceled
	}
	if effect.Released {
		delete(st.mux.streams, st.id)
	}
	if effect.StopScope != "" || effect.Released {
		st.signal()
	}
	if effect.Released || st.inStopped && st.outStopped {
		st.stop()
	}
}

func (m *Mux) clear() {
	for _, st := range m.streams {
		st.err = m.carrier.Err()
		st.input = bytes.Buffer{}
		st.stop()
		st.signal()
	}
	clear(m.streams)
}

func (m *Mux) abort(st *stream, code string) {
	if m.streams[st.id] != st || st.inStopped && st.outStopped {
		return
	}
	m.cancelID++
	message := v1.Cancel{Type: "cancel", StreamID: v1.U64(st.id), CancelID: m.cancelID, Scope: "all", Code: code}
	if _, err := m.send(message); err != nil && m.carrier.Err() == nil {
		m.carrier.Abort()
	}
}

func (st *stream) signal() {
	close(st.wake)
	st.wake = make(chan struct{})
}

func (st *stream) wait(deadline time.Time) error {
	wake := st.wake
	st.mux.mu.Unlock()
	defer st.mux.mu.Lock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-wake:
		return nil
	case <-st.mux.carrier.Done():
		return st.mux.carrier.Err()
	case <-st.ctx.Done():
		select {
		case <-wake:
			return nil
		default:
			return st.ctx.Err()
		}
	case <-timeout:
		return os.ErrDeadlineExceeded
	}
}

func (st *stream) grant(n uint64) error {
	_, err := st.mux.send(v1.WindowUpdate{Type: "window_update", StreamID: v1.U64(st.id), Direction: direction(st.inKind), Credit: v1.U64(n)})
	return err
}

func (st *stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	m := st.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		if st.err != nil {
			return 0, st.err
		}
		if st.inStopped {
			return 0, context.Canceled
		}
		if !st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		if st.input.Len() > 0 {
			break
		}
		if st.inEnded {
			return 0, io.EOF
		}
		if !st.inWindow {
			if err := st.grant(uint64(m.window)); err != nil {
				return 0, err
			}
			st.inWindow = true
		}
		if err := st.wait(st.readDeadline); err != nil {
			return 0, err
		}
	}
	n, _ := st.input.Read(p)
	effect, err := m.state.Consume(st.id, direction(st.inKind), uint64(n), time.Now())
	m.finish(effect, err)
	st.apply(effect.Stream)
	if err != nil {
		return n, err
	}
	st.updating += uint64(n)
	// Return credit in batches. The last credit for a direction can cross the
	// sender's end, and the state machine discards it at the sender.
	if !st.inEnded && st.updating >= uint64(max(1, m.window/2)) {
		credit := st.updating
		st.updating = 0
		return n, st.grant(credit)
	}
	return n, nil
}

func (st *stream) Write(p []byte) (written int, err error) {
	for len(p) != 0 {
		n, err := st.writeChunk(p)
		written += n
		if err != nil {
			return written, err
		}
		p = p[n:]
	}
	return written, nil
}

func (st *stream) writeChunk(p []byte) (int, error) {
	m := st.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		if st.err != nil {
			return 0, st.err
		}
		if st.outEnded || st.outStopped {
			return 0, io.ErrClosedPipe
		}
		if err := st.ctx.Err(); err != nil {
			return 0, err
		}
		if !st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		if st.credit > 0 {
			break
		}
		if err := st.wait(st.writeDeadline); err != nil {
			return 0, err
		}
	}
	n := min(len(p), m.carrier.limits.MaxChunkBytes, int(st.credit))
	_, err := m.send(v1.Chunk{Kind: st.outKind, StreamID: st.id, Payload: p[:n]})
	if err != nil {
		m.abort(st, "stream_error")
		return 0, err
	}
	st.credit -= uint64(n)
	st.sent += uint64(n)
	return n, nil
}

func (st *stream) CloseWrite() error {
	m := st.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	if st.outEnded || st.outStopped {
		return nil
	}
	st.outEnded = true
	id, sent := v1.U64(st.id), v1.U64(st.sent)
	var message any
	switch st.outKind {
	case v1.RequestBody:
		message = v1.RequestEnd{Type: "request_end", StreamID: id, BytesSent: sent}
	case v1.ResponseBody:
		message = v1.ResponseEnd{Type: "response_end", StreamID: id, BytesSent: sent}
	default:
		message = v1.WebSocketEnd{Type: "websocket_end", StreamID: id, Direction: direction(st.outKind), BytesSent: sent}
	}
	_, err := m.send(message)
	if err != nil {
		m.abort(st, "stream_error")
	}
	return err
}

func (st *stream) Close() error {
	st.AbortStream()
	return nil
}

func (st *stream) AbortStream() {
	m := st.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	m.abort(st, "request_cancelled")
	st.stop()
}

func (st *stream) SetReadDeadline(deadline time.Time) error {
	st.mux.mu.Lock()
	defer st.mux.mu.Unlock()
	st.readDeadline = deadline
	st.signal()
	return nil
}

func (st *stream) SetWriteDeadline(deadline time.Time) error {
	st.mux.mu.Lock()
	defer st.mux.mu.Unlock()
	st.writeDeadline = deadline
	st.signal()
	return nil
}

func (st *stream) SetDeadline(deadline time.Time) error {
	st.mux.mu.Lock()
	defer st.mux.mu.Unlock()
	st.readDeadline, st.writeDeadline = deadline, deadline
	st.signal()
	return nil
}

func (st *stream) LocalAddr() net.Addr  { return st.mux.carrier.conn.LocalAddr() }
func (st *stream) RemoteAddr() net.Addr { return st.mux.carrier.conn.RemoteAddr() }

// Wait joins application dispatch after the carrier has retired.
func (m *Mux) Wait() {
	<-m.Done()
	m.workers.Wait()
}

func (m *Mux) UnregisterRequests() <-chan v1.U64 { return m.unregister }

func (m *Mux) nextCommandID() v1.U64 {
	m.commandID += 2
	if m.local == sessionstate.Service {
		return m.commandID - 1
	}
	return m.commandID
}

func (m *Mux) BeginDrain(deadline time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.Snapshot().Phase == sessionstate.Draining {
		return nil
	}
	ms := int(min(30*time.Second, max(time.Millisecond, time.Until(deadline))) / time.Millisecond)
	_, err := m.send(v1.Drain{Type: "drain", CommandID: m.nextCommandID(), DeadlineMS: ms, Code: "shutdown"})
	return err
}

// PublishStatus sends the current local status. When a readiness check was
// configured, the caller must run Probe at the negotiated interval.
func (m *Mux) PublishStatus() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	effect, err := m.state.Advance(now)
	m.finish(effect, err)
	if err != nil {
		return err
	}
	snap := m.state.Snapshot()
	code := "initializing"
	if snap.LocalReady {
		code = "ready"
	}
	if snap.Phase == sessionstate.Draining {
		return nil
	}
	_, err = m.send(v1.InstanceStatus{Type: "instance_status", Sequence: v1.U64(snap.Sequence + 1),
		Ready: snap.LocalReady, Code: code, ObservedAt: now.Unix()})
	return err
}

func (m *Mux) Probe(ctx context.Context, check func(context.Context) error) error {
	m.mu.Lock()
	effect, err := m.state.StartProbe(time.Now())
	m.finish(effect, err)
	deadline := m.state.Snapshot().ProbeDeadline
	m.mu.Unlock()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	pass := check(ctx) == nil && ctx.Err() == nil
	m.mu.Lock()
	defer m.mu.Unlock()
	effect, err = m.state.FinishProbe(pass, time.Now())
	m.finish(effect, err)
	return err
}

func (m *Mux) UnregisterIfIdle() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	snapshot := m.state.Snapshot()
	if m.local != sessionstate.Service || snapshot.Phase != sessionstate.Draining || !snapshot.Fenced ||
		snapshot.Streams.Active != 0 || len(m.workerSlots) != 0 || snapshot.PendingDrains != 0 || snapshot.UnregisterPending {
		return nil
	}
	ms := int(min(30*time.Second, max(time.Millisecond, time.Until(snapshot.HardDeadline))) / time.Millisecond)
	_, err := m.send(v1.Unregister{Type: "unregister", CommandID: m.nextCommandID(), DeadlineMS: ms, Code: "shutdown"})
	return err
}
