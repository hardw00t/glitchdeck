package proxy

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/h2tap"
)

func TestH2FaultCountsResetWrittenBeforeRequestCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	request, cancelRequest := context.WithCancel(ctx)
	defer cancelRequest()
	server, client := net.Pipe()
	defer client.Close()
	deadline, _ := ctx.Deadline()
	if err := client.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	releaseWrite := sync.OnceFunc(func() { close(release) })
	defer releaseWrite()
	tap := h2tap.New(h2PausedWrite{server, release})
	defer tap.Close()

	p := New(nil, fault.Config{Rules: []fault.Rule{{
		ID: "refuse", Enabled: true, Match: fault.Match{Proto: "h2", Seq: []uint64{1}},
		Fault: fault.Fault{Type: "h2-glitch", Params: map[string]any{"code": "REFUSED_STREAM"}},
	}}}, nil)
	defer p.Close()
	waiting := make(chan struct{}, 1)
	p.ctx = h2ObservedSession{p.ctx, request, waiting}
	r := httptest.NewRequestWithContext(context.WithValue(request, connKey{}, ConnMeta{Tap: tap}), http.MethodGet, "/", nil)
	r.Host, r.Proto, r.ProtoMajor, r.ProtoMinor = "127.0.0.1", "HTTP/2.0", 2, 0
	r.Header.Set(h2tap.StreamHeader, "1")
	writeResult := make(chan error, 1)
	w := h2AsyncFlush{httptest.NewRecorder(), func() {
		go func() {
			// Empty HEADERS with END_HEADERS on stream 1 triggers the tap.
			_, err := tap.Write([]byte{0, 0, 0, 1, 4, 0, 0, 0, 1})
			writeResult <- err
		}()
		<-request.Done()
	}}
	handled := make(chan struct{})
	go func() {
		defer close(handled)
		p.ServeHTTP(w, r)
	}()

	frame, payload, err := h2tap.ReadFrame(client)
	if err != nil {
		t.Fatal(err)
	}
	if frame.Type != 3 || frame.Stream != 1 || !bytes.Equal(payload, []byte{0, 0, 0, 7}) {
		t.Fatalf("received frame %+v payload %x, want REFUSED_STREAM on stream 1", frame, payload)
	}
	cancelRequest()
	// Release the write only after the handler selects its settlement path or returns early.
	select {
	case <-waiting:
	case <-handled:
	case <-ctx.Done():
		t.Fatal("handler did not reach fault accounting")
	}
	releaseWrite()
	select {
	case err := <-writeResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("frame write did not finish")
	}
	if err := p.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	stats := p.Stats()["refuse"]
	if stats.Applied != 1 || stats.Skipped != 0 {
		t.Fatalf("fault stats: %+v; want one applied fault and no skips", stats)
	}
}

type h2PausedWrite struct {
	net.Conn
	release <-chan struct{}
}

func (c h2PausedWrite) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	<-c.release
	return n, err
}

type h2AsyncFlush struct {
	*httptest.ResponseRecorder
	flush func()
}

func (w h2AsyncFlush) Flush() { w.flush() }

type h2ObservedSession struct {
	context.Context
	request context.Context
	waiting chan<- struct{}
}

func (s h2ObservedSession) Done() <-chan struct{} {
	if s.request.Err() != nil {
		select {
		case s.waiting <- struct{}{}:
		default:
		}
	}
	return s.Context.Done()
}
