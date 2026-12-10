package ui

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

type gd2419PublicationWriter struct {
	*httptest.ResponseRecorder
	change   func()
	done     chan struct{}
	blocked  bool
	deadline time.Time
}

func (w *gd2419PublicationWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func (w *gd2419PublicationWriter) Write(data []byte) (int, error) {
	started := make(chan struct{})
	go func() {
		close(started)
		w.change()
		close(w.done)
	}()
	<-started
	return w.ResponseRecorder.Write(data)
}

func (w *gd2419PublicationWriter) Flush() {
	select {
	case <-w.done:
	case <-time.After(30 * time.Millisecond):
		w.blocked = true
	}
	w.ResponseRecorder.Flush()
}

func TestGD2419FaultStatePublicationFencedThroughFlush(t *testing.T) {
	for _, path := range []string{"/api/faults", "/api/state"} {
		for _, replace := range []bool{false, true} {
			t.Run(path+map[bool]string{false: "/revision", true: "/generation"}[replace], func(t *testing.T) {
				bus := telemetry.New()
				p := proxy.New(nil, fault.Config{}, bus)
				defer p.Close()
				w := &gd2419PublicationWriter{ResponseRecorder: httptest.NewRecorder(), done: make(chan struct{})}
				w.change = func() {
					if replace {
						p.Reset()
					} else {
						p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}})
					}
				}
				r := httptest.NewRequest(http.MethodGet, path, nil)
				r.Host, r.RemoteAddr = "127.0.0.1", "127.0.0.1:1234"
				before := time.Now()
				New(p, bus, Options{}).ServeHTTP(w, r)
				select {
				case <-w.done:
				case <-time.After(time.Second):
					t.Fatal("registry change remained blocked after response")
				}
				if w.Code != http.StatusOK || !w.Flushed || !w.blocked {
					t.Fatalf("response not fenced through flush: status=%d flushed=%t blocked=%t", w.Code, w.Flushed, w.blocked)
				}
				if !w.deadline.After(before) || w.deadline.After(before.Add(6*time.Second)) {
					t.Fatal("response did not set a bounded write deadline")
				}
			})
		}
	}
}
