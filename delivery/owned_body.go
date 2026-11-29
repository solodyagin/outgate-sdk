package delivery

import (
	"io"
	"net"
	"sync"
)

// ownedBody streams without buffers or workers. Started reads remain owned even
// if the underlying Close returns first. Concurrent Close calls join one owner.
type ownedBody struct {
	body            io.ReadCloser
	mu              sync.Mutex
	cond            *sync.Cond
	closing, closed bool
	reads           int
	err             error
}

func ownBody(body io.ReadCloser) *ownedBody {
	b := &ownedBody{body: body}
	b.cond = sync.NewCond(&b.mu)
	return b
}
func (b *ownedBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closing {
		b.mu.Unlock()
		return 0, net.ErrClosed
	}
	b.reads++
	b.mu.Unlock()
	defer func() { b.mu.Lock(); b.reads--; b.cond.Broadcast(); b.mu.Unlock() }()
	return b.body.Read(p)
}
func (b *ownedBody) Close() error {
	b.mu.Lock()
	if b.closing {
		for !b.closed {
			b.cond.Wait()
		}
		err := b.err
		b.mu.Unlock()
		return err
	}
	b.closing = true
	b.mu.Unlock()
	err := b.body.Close()
	b.mu.Lock()
	b.err = err
	b.closed = true
	b.cond.Broadcast()
	b.mu.Unlock()
	return err
}

// finish joins actual Close and every previously started Read. It deliberately
// retains ownership when an underlying operation ignores cancellation.
func (b *ownedBody) finish() {
	_ = b.Close()
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.reads != 0 {
		b.cond.Wait()
	}
}
