package execrun

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestPassiveSignatureRedactsJSONAssertionActual(t *testing.T) {
	digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Stripe-Signature", "v1="+digest)
		_ = json.NewEncoder(w).Encode(map[string]string{"actual": digest})
	}))
	defer app.Close()
	doc := tape.Tape{Version: 2, Target: app.URL, Assertions: []tape.Assertion{{Name: "mismatch", HTTPGet: "/", JSONEq: map[string]any{"actual": "ordinary"}}}}
	results, _, err := tape.RunWithTLS(t.Context(), doc, "", "", false)
	if err != nil || len(results) != 1 || len(results[0].Failures) != 1 || !strings.Contains(results[0].Failures[0], "REDACTED") || strings.Contains(results[0].Failures[0], digest) {
		t.Error("tape test exposed a registered assertion value")
	}
	exec := Run(t.Context(), doc, Options{Command: []string{os.Args[0], "-test.run=^$"}, JSON: true, AllowZeroTraffic: true})
	if len(exec.Assertions) != 1 || len(exec.Assertions[0].Failures) != 1 || !strings.Contains(exec.Assertions[0].Failures[0], "REDACTED") || strings.Contains(exec.Assertions[0].Failures[0], digest) {
		t.Error("exec exposed a registered assertion value")
	}
}

func TestExecScreensObservedChildOutputAtReportTime(t *testing.T) {
	digest := strings.Repeat("c", 32) + strings.Repeat("d", 32)
	if os.Getenv("GD_V243_OUTPUT_CHILD") == "1" {
		signature := "t=1,v1=" + digest
		response, err := http.Get(os.Getenv("GLITCHDECK_PROXY_URL") + "/")
		if err != nil {
			os.Exit(2)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		fmt.Fprint(os.Stdout, signature)
		fmt.Fprint(os.Stderr, signature)
		return
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Stripe-Signature", "v1="+digest)
	}))
	defer app.Close()
	t.Setenv("GD_V243_OUTPUT_CHILD", "1")
	for _, limit := range []int{4096, 32} {
		r := Run(t.Context(), tape.Tape{Target: app.URL}, Options{Command: []string{os.Args[0], "-test.run=^TestExecScreensObservedChildOutputAtReportTime$", digest}, JSON: true, TailBytes: limit})
		raw, err := json.Marshal(r)
		if err != nil || r.ExitCode != 0 || strings.Contains(string(raw), digest) || r.Exec.StdoutTail != "" || r.Exec.StderrTail != "" || !r.Exec.StdoutTruncated || !r.Exec.StderrTruncated {
			t.Errorf("report retained observed child output with tail limit %d", limit)
		}
	}
}
