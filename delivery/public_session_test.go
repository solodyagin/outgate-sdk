package delivery

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
)

func TestPublicSessionRequiresExactlyOneCurrentBinding(t *testing.T) {
	id := delegation.Identity{Issuer: "https://issuer.example", Actor: "browser", Target: "api", Subject: "user",
		KeyID: "issuer-key", SessionID: "session", TokenID: "token", ExpiresAt: time.Now().Add(time.Minute)}
	foreign := id
	foreign.Target = "foreign"
	expired := id
	expired.ExpiresAt = time.Now().Add(-time.Second)
	cases := []struct {
		name string
		bind func(context.Context) error
		want error
	}{
		{"missing", func(context.Context) error { return nil }, ErrDelivery},
		{"foreign", func(ctx context.Context) error { return BindUserSession(ctx, foreign) }, ErrDelivery},
		{"expired", func(ctx context.Context) error { return BindUserSession(ctx, expired) }, ErrDelivery},
		{"duplicate", func(ctx context.Context) error {
			_ = BindUserSession(ctx, id)
			_ = BindUserSession(ctx, id)
			return nil
		}, ErrDelivery},
		{"panic", func(context.Context) error { panic("application panic") }, ErrUnavailable},
		{"valid", func(ctx context.Context) error { return BindUserSession(ctx, id) }, nil},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/events", nil)
			var held context.Context
			cfg := &PublicSessionConfig{Authenticate: func(req *http.Request) error {
				held = req.Context()
				return test.bind(held)
			}}
			got, err := authenticateSession(cfg, r, Binding{Target: "api"})
			if !errors.Is(err, test.want) || (test.want == nil && got != id) {
				t.Fatalf("got identity %v and error %v, want %v", got, err, test.want)
			}
			if !errors.Is(BindUserSession(held, id), ErrDelivery) {
				t.Fatal("late callback retained binding authority")
			}
		})
	}
	if !errors.Is(BindUserSession(t.Context(), id), ErrDelivery) {
		t.Fatal("an arbitrary request acquired binding authority")
	}
}
