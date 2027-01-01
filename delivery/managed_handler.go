package delivery

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"
)

// Handler tracks actual execution, including callbacks which ignore cancellation.
// Do not copy it. Stop the transport and call Shutdown before closing stores
// borrowed by Prepare, Authorize, renewal callbacks or ReplayStore. A timed-out wait retains ownership.
type Handler struct {
	mu       sync.Mutex
	config   HandlerConfig
	next     http.Handler
	draining bool
	active   int
	idle     chan struct{}
}

// NewManagedHandler is NewHandler with explicit shutdown ownership. It starts
// no workers. Shutdown is permanent and does not cancel active requests; their
// existing security and transport deadlines still apply.
func NewManagedHandler(config HandlerConfig, next http.Handler) (*Handler, error) {
	if err := validateHandler(config, next); err != nil {
		return nil, err
	}
	if config.Public != nil {
		public := *config.Public
		if public.HTTPRenewal != nil {
			renewal := *public.HTTPRenewal
			renewal.Paths = slices.Clone(renewal.Paths)
			public.HTTPRenewal = &renewal
		}
		if public.Session != nil {
			session := *public.Session
			session.Paths = slices.Clone(session.Paths)
			session.WebSocketPaths = slices.Clone(session.WebSocketPaths)
			public.Session = &session
		}
		config.Public = &public
	}
	idle := make(chan struct{})
	close(idle)
	return &Handler{config: config, next: next, idle: idle}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	if h.draining {
		h.mu.Unlock()
		if r.ProtoMajor == 1 {
			r.Close = true
			w.Header().Set("Connection", "close")
		}
		reject(w, ErrUnavailable)
		return
	}
	if h.active == 0 {
		h.idle = make(chan struct{})
	}
	h.active++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.active--
		if h.active == 0 {
			close(h.idle)
		}
	}()
	h.config.serve(w, r, h.next, time.Now)
}

// Shutdown rejects new admission and waits for actual handler/callback return.
// Cancellation only ends this wait. It neither releases active owners nor makes
// borrowed stores safe to close. It can be called again with a fresh context.
func (h *Handler) Shutdown(ctx context.Context) error {
	h.mu.Lock()
	h.draining = true
	idle := h.idle
	h.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
