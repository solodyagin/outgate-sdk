package wss

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

const (
	pingInterval = 15 * time.Second
	pongTimeout  = 10 * time.Second
)

// Carrier exchanges registered WSS wire messages. Receive must have a single
// caller which reads continuously, including while application streams are idle.
// The session owner is responsible for applying sessionstate and flow control.
type Carrier struct {
	conn         *websocket.Conn
	limits       v1.RegisterAckLimits
	writeLimit   time.Duration
	register     []byte
	ack          []byte
	ctx          context.Context
	cancel       context.CancelCauseFunc
	writeMu      sync.Mutex
	closeOnce    sync.Once
	expectedPong atomic.Uint64
	pong         chan uint64
}

func newCarrier(conn *websocket.Conn, register v1.Register, ack v1.RegisterAck) *Carrier {
	ctx, cancel := context.WithCancelCause(context.Background())
	registration, _ := json.Marshal(register)
	agreement, _ := json.Marshal(ack)
	c := &Carrier{
		conn: conn, limits: ack.Limits, writeLimit: time.Duration(ack.Timeouts.WriteMS) * time.Millisecond, register: registration, ack: agreement,
		ctx: ctx, cancel: cancel, pong: make(chan uint64, 1),
	}
	conn.SetReadLimit(int64(max(c.limits.MaxControlBytes, c.limits.MaxChunkBytes+16)))
	conn.SetPongHandler(func(payload string) error {
		if len(payload) == 8 {
			seq := binary.BigEndian.Uint64([]byte(payload))
			if seq != 0 && seq == c.expectedPong.Load() {
				select {
				case c.pong <- seq:
				default:
				}
			}
		}
		return nil
	})
	go c.heartbeat()
	return c
}

func (c *Carrier) Registration() (v1.Register, v1.RegisterAck) {
	register, _ := v1.DecodeRegister(c.register)
	ack, _ := v1.DecodeRegisterAck(c.ack)
	return register, ack
}

func (c *Carrier) Done() <-chan struct{} { return c.ctx.Done() }
func (c *Carrier) Err() error            { return context.Cause(c.ctx) }

func (c *Carrier) Close() error {
	c.close(io.EOF, websocket.CloseNormalClosure, "normal_close")
	return nil
}

func (c *Carrier) Revoke() {
	c.close(v1.ErrProtocol, 4003, "security_revoked")
}

func (c *Carrier) Abort() {
	c.close(v1.ErrProtocol, closeProtocol, "protocol_error")
}

func (c *Carrier) close(err error, code int, reason string) {
	c.closeOnce.Do(func() {
		c.cancel(err)
		if code == 0 {
			_ = c.conn.Close()
			return
		}
		closeConn(c.conn, code, reason)
	})
}

// Send writes one ordered wire message. A failed physical write terminates
// the carrier. The caller must never resubmit an application request.
func (c *Carrier) Send(message any) error {
	return c.send(message, time.Time{})
}

func (c *Carrier) send(message any, deadline time.Time) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.Err(); err != nil {
		return err
	}
	writeDeadline := time.Now().Add(c.writeLimit)
	if !deadline.IsZero() && deadline.Before(writeDeadline) {
		writeDeadline = deadline
	}
	var err error
	if chunk, ok := message.(v1.Chunk); ok {
		raw, encodeErr := v1.EncodeChunk(chunk, c.limits.MaxChunkBytes)
		if encodeErr != nil {
			return encodeErr
		}
		err = writeFrameUntil(c.conn, websocket.BinaryMessage, raw, writeDeadline)
	} else {
		valid, ok := message.(interface{ Validate() error })
		if !ok || valid.Validate() != nil {
			return v1.ErrProtocol
		}
		err = writeJSONUntil(c.conn, message, c.limits.MaxControlBytes, writeDeadline)
	}
	if err != nil {
		c.close(err, 0, "")
	}
	return err
}

func writeFrame(conn *websocket.Conn, kind int, raw []byte) error {
	return writeFrameUntil(conn, kind, raw, time.Now().Add(writeTimeout))
}

func writeFrameUntil(conn *websocket.Conn, kind int, raw []byte, deadline time.Time) error {
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	return conn.WriteMessage(kind, raw)
}

// Receive decodes one complete wire message with the negotiated limit for
// its kind. It does not grant credit or dispatch the message.
func (c *Carrier) Receive() (any, error) {
	kind, reader, err := c.conn.NextReader()
	if err != nil {
		c.close(err, 0, "")
		return nil, err
	}
	limit := c.limits.MaxControlBytes
	if kind == websocket.BinaryMessage {
		limit = c.limits.MaxChunkBytes + 16
	}
	raw, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil {
		c.close(err, 0, "")
		return nil, err
	}
	if len(raw) <= limit {
		switch kind {
		case websocket.TextMessage:
			var message any
			message, err = decodeControl(raw)
			if err == nil {
				return message, nil
			}
		case websocket.BinaryMessage:
			var message v1.Chunk
			message, err = v1.DecodeChunk(raw, c.limits.MaxChunkBytes)
			if err == nil {
				return message, nil
			}
		}
	}
	c.Abort()
	return nil, v1.ErrProtocol
}

func (c *Carrier) heartbeat() {
	ticks := time.NewTicker(pingInterval)
	defer ticks.Stop()
	var seq uint64
	var missed int
	for {
		select {
		case <-c.Done():
			return
		case <-ticks.C:
		}
		seq++
		c.expectedPong.Store(seq)
		var payload [8]byte
		binary.BigEndian.PutUint64(payload[:], seq)
		err := c.conn.WriteControl(websocket.PingMessage, payload[:], time.Now().Add(writeTimeout))
		if err != nil {
			c.close(err, 0, "")
			return
		}
		if c.awaitPong(seq) {
			missed = 0
			continue
		}
		missed++
		if missed == 2 {
			c.close(context.DeadlineExceeded, 0, "")
			return
		}
	}
}

func (c *Carrier) awaitPong(seq uint64) bool {
	timer := time.NewTimer(pongTimeout)
	defer timer.Stop()
	for {
		select {
		case <-c.Done():
			return false
		case <-timer.C:
			return false
		case got := <-c.pong:
			if got == seq {
				return true
			}
		}
	}
}

func decodeControl(raw []byte) (any, error) {
	var tag struct{ Type string }
	if err := json.Unmarshal(raw, &tag); err != nil {
		return nil, v1.ErrProtocol
	}
	switch tag.Type {
	case "instance_status":
		return v1.DecodeInstanceStatus(raw)
	case "drain":
		return v1.DecodeDrain(raw)
	case "drain_ack":
		return v1.DecodeDrainAck(raw)
	case "unregister":
		return v1.DecodeUnregister(raw)
	case "unregister_ack":
		return v1.DecodeUnregisterAck(raw)
	case "reconnect":
		return v1.DecodeReconnect(raw)
	case "request_start":
		return v1.DecodeRequestStart(raw)
	case "response_start":
		return v1.DecodeResponseStart(raw)
	case "request_end":
		return v1.DecodeRequestEnd(raw)
	case "response_end":
		return v1.DecodeResponseEnd(raw)
	case "window_update":
		return v1.DecodeWindowUpdate(raw)
	case "cancel":
		return v1.DecodeCancel(raw)
	case "cancel_ack":
		return v1.DecodeCancelAck(raw)
	case "websocket_open":
		return v1.DecodeWebSocketOpen(raw)
	case "websocket_open_ack":
		return v1.DecodeWebSocketOpenAck(raw)
	case "websocket_end":
		return v1.DecodeWebSocketEnd(raw)
	default:
		return nil, v1.ErrProtocol
	}
}
