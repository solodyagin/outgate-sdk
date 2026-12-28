package wss

import (
	"errors"
	"sync"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-sdk/wssstate"
)

// Session serializes the session model with wire writes. Its callbacks run on
// the session reader, so must complete without waiting for application I/O or
// calling back into Session.
type Session struct {
	mu        sync.Mutex
	carrier   *Carrier
	state     *sessionstate.State
	local     sessionstate.Role
	peer      sessionstate.Role
	done      chan struct{}
	receive   func(any, wssstate.Effect)
	frameSent func(any, wssstate.Effect)
	closed    func()
}

// Bind attaches a registered carrier to the session model. receive observes
// validated messages and their effects. Nonempty effects from locally sent
// messages or Consume are returned to their respective caller.
func Bind(carrier *Carrier, local sessionstate.Role, securityDeadline time.Time, receive func(any, wssstate.Effect)) (*Session, error) {
	if receive == nil {
		return nil, sessionstate.ErrState
	}
	s, err := newSession(carrier, local, securityDeadline)
	if err != nil {
		return nil, err
	}
	s.receive = receive
	go s.run()
	return s, nil
}

func newSession(carrier *Carrier, local sessionstate.Role, securityDeadline time.Time) (*Session, error) {
	if carrier == nil || !time.Now().Before(securityDeadline) {
		return nil, sessionstate.ErrState
	}
	const maxCommands = 8
	state, err := sessionstate.New(sessionstate.Config{
		Local: local, MaxControlBytes: v1.MaxControlBytes, RegisterTimeout: registerTimeout,
		MaxCommands: maxCommands, MaxPendingCancels: 64,
	})
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if err = state.Begin(now); err != nil {
		return nil, err
	}
	register, ack := carrier.Registration()
	if _, err = state.Apply(sessionstate.Service, register, now); err != nil {
		return nil, err
	}
	peer := sessionstate.Gateway
	if local == sessionstate.Gateway {
		peer = sessionstate.Service
		if _, err = state.AuthorizeRegistration(now); err != nil {
			return nil, err
		}
	}
	if _, err = state.Apply(sessionstate.Gateway, ack, now); err != nil {
		return nil, err
	}
	if _, err = state.RenewSecurity(true, securityDeadline, now); err != nil {
		return nil, err
	}
	return &Session{carrier: carrier, state: state, local: local, peer: peer, done: make(chan struct{})}, nil
}

func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) Snapshot() sessionstate.Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Snapshot()
}

// Send validates and writes a frame in session order.
func (s *Session) Send(message any) (wssstate.Effect, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.send(message)
}

func (s *Session) send(message any) (wssstate.Effect, error) {
	if err := s.carrier.Err(); err != nil {
		return wssstate.Effect{}, err
	}
	effect, err := s.state.Apply(s.local, message, time.Now())
	if err != nil {
		s.finish(effect, err)
		return effect.Stream, err
	}
	if err = s.carrier.send(message, s.state.Snapshot().Deadline); err != nil {
		return effect.Stream, err
	}
	if s.frameSent != nil {
		s.frameSent(message, effect.Stream)
	}
	s.finish(effect, err)
	return effect.Stream, nil
}

// Consume accounts for delivered bytes without implicitly granting peer credit.
func (s *Session) Consume(id uint64, direction string, count uint64) (wssstate.Effect, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	effect, err := s.state.Consume(id, direction, count, time.Now())
	s.finish(effect, err)
	return effect.Stream, err
}

func (s *Session) RenewSecurity(ready bool, deadline time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	effect, err := s.state.RenewSecurity(ready, deadline, time.Now())
	s.finish(effect, err)
	return err
}

// ConfirmExcluded acknowledges unregister only after routing ownership has
// actually been withdrawn and the application has cleaned up its streams.
func (s *Session) ConfirmExcluded(commandID v1.U64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if effect, err := s.state.ConfirmExcluded(time.Now()); err != nil {
		s.finish(effect, err)
		return err
	}
	_, err := s.send(v1.UnregisterAck{Type: "unregister_ack", CommandID: commandID})
	return err
}

func (s *Session) Revoke() {
	s.carrier.Revoke()
}

func (s *Session) Close() error {
	return s.carrier.Close()
}

func (s *Session) run() {
	timerDone := make(chan struct{})
	go func() {
		defer close(timerDone)
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-s.carrier.Done():
				return
			case <-ticker.C:
				s.mu.Lock()
				effect, err := s.state.Advance(time.Now())
				s.finish(effect, err)
				s.mu.Unlock()
			}
		}
	}()
	defer func() {
		<-timerDone
		s.mu.Lock()
		_, _ = s.state.Disconnected(false, time.Now())
		if s.closed != nil {
			s.closed()
		}
		s.mu.Unlock()
		close(s.done)
	}()
	for {
		message, err := s.carrier.Receive()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.accept(message)
		s.mu.Unlock()
	}
}

func (s *Session) accept(message any) {
	effect, err := s.state.Apply(s.peer, message, time.Now())
	if err != nil && !errors.Is(err, wssstate.ErrBodyLength) {
		if effect.CloseTransport {
			s.finish(effect, err)
		} else {
			s.carrier.Abort()
		}
		return
	}
	s.receive(message, effect.Stream)
	if errors.Is(err, wssstate.ErrBodyLength) && s.frameSent == nil {
		s.carrier.Abort()
		return
	}
	if effect.Stream.Ack != nil {
		if effect.Stream.StatelessAck {
			_ = s.carrier.Send(*effect.Stream.Ack)
		} else if _, err := s.send(*effect.Stream.Ack); err != nil {
			s.carrier.Abort()
		}
	}
	if effect.Reply != nil {
		if _, err := s.send(*effect.Reply); err != nil {
			s.carrier.Abort()
		}
	}
	s.finish(effect, err)
}

func (s *Session) finish(effect sessionstate.Effect, err error) {
	if !effect.CloseTransport {
		return
	}
	switch {
	case errors.Is(err, sessionstate.ErrSecurity):
		s.carrier.Revoke()
	case errors.Is(err, sessionstate.ErrTimeout):
		s.carrier.close(err, 1013, "server_shutdown")
	case err != nil:
		s.carrier.Abort()
	default:
		_ = s.carrier.Close()
	}
}
