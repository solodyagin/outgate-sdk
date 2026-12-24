package quichttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebSocketConnectRejectsForeignAuthorityAndInvalidUpgrade(t *testing.T) {
	var dispatches, completed atomic.Int32
	gateway, _, _, _ := session(t, 1, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatches.Add(1)
		if r.URL.Path == "/probe" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n" +
			"Upgrade: websocket\r\nSec-WebSocket-Accept: invalid\r\n\r\n")
		if err == nil {
			err = rw.Flush()
		}
		if err != nil {
			t.Error(err)
		}
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream, err := gateway.client.OpenRequestStream(ctx)
	must(t, err)
	deadline, _ := ctx.Deadline()
	must(t, stream.SetDeadline(deadline))
	wrong := &http.Request{Method: http.MethodConnect, Host: "elsewhere.example:443", URL: &url.URL{Host: "elsewhere.example:443"},
		Header: http.Header{requestIDHeader: {"1"}, "User-Agent": {""}}}
	must(t, stream.SendRequestHeader(wrong))
	denied, err := stream.ReadResponse()
	must(t, err)
	if denied.StatusCode != http.StatusBadRequest || dispatches.Load() != 0 {
		t.Fatal("foreign CONNECT reached the application", denied.StatusCode, dispatches.Load())
	}
	_, err = io.Copy(io.Discard, denied.Body)
	must(t, err)
	stream.CancelWrite(websocketCancelCode)
	must(t, denied.Body.Close())

	upgrade := request(t, ctx, http.MethodGet, "/socket", nil)
	upgrade.Header.Set("Connection", "Upgrade")
	upgrade.Header.Set("Upgrade", "websocket")
	upgrade.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	result, err := gateway.RoundTripWebSocketWithCompletion(upgrade, func() { completed.Add(1) })
	if result != nil || !errors.Is(err, ErrRequest) || completed.Load() != 1 || dispatches.Load() != 1 {
		t.Fatal("invalid 101 escaped gateway validation", result, err, completed.Load(), dispatches.Load())
	}

	probe, err := gateway.RoundTrip(request(t, ctx, http.MethodGet, "/probe", nil))
	must(t, err)
	drain(t, probe)
	if probe.StatusCode != http.StatusNoContent {
		t.Fatal("invalid upgrade disrupted ordinary HTTP", probe.StatusCode)
	}
}
