package execrun

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

func TestGD2419ExecRecordingChecksCaptureAndLiveRegistries(t *testing.T) {
	const captureKey = "opaque capture signing material"
	const liveKey = "opaque late signing material"
	t.Setenv("GD2419_CAPTURE_KEY", captureKey)
	t.Setenv("GD2419_LIVE_KEY", liveKey)
	for _, tc := range []struct {
		name, body string
		blocked    bool
	}{
		{"capture", captureKey, true},
		{"live", liveKey, true},
		{"ordinary", "ordinary response body", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, tc.body)
			}))
			defer upstream.Close()
			target, err := proxy.ParseExplicitTarget(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			p := proxy.New(target, fault.Config{}, nil)
			defer p.Close()
			recording := ui.NewRecorder()
			recording.SetCassetteMetadata(upstream.URL, nil)
			recording.Start(p)
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = "127.0.0.1"
			p.ServeHTTP(w, req)
			if w.Code != http.StatusOK || recording.RecordedSteps() != 1 {
				t.Fatalf("expected one successful recorded exchange: status=%d steps=%d", w.Code, recording.RecordedSteps())
			}
			(signing.Config{SecretEnv: "GD2419_CAPTURE_KEY"}).ObserveSecret(p.SigningSensitive())
			recording.Stop()
			p.Reset()
			(signing.Config{SecretEnv: "GD2419_LIVE_KEY"}).ObserveSecret(p.SigningSensitive())
			path := filepath.Join(t.TempDir(), "out.yaml")
			err = writeRecording(recording, p, tape.Tape{Name: "recording"}, Options{TapeOut: path})
			data, readErr := os.ReadFile(path)
			if tc.blocked {
				var blocked *tape.ExportBlockedError
				if !errors.As(err, &blocked) || !errors.Is(readErr, os.ErrNotExist) {
					t.Fatalf("expected a blocked export and no file: export=%v read=%v", err, readErr)
				}
			} else if err != nil || readErr != nil || !strings.Contains(string(data), tc.body) {
				t.Fatalf("ordinary response not exported: export=%v read=%v", err, readErr)
			}
		})
	}
}
