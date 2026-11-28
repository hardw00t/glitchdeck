//go:build smoke

package ci

import (
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

var smokeSSE = flag.Bool("smoke-sse", false, "exercise the SSE fault as well as the HTTP fault")

func TestExecSmoke(t *testing.T) {
	args := flag.Args()
	if len(args) < 2 {
		t.Fatal("pass the glitchdeck binary and child argv after -args")
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/plain":
			fmt.Fprint(w, "smoke\n")
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: first\n\ndata: second\n\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	caPath := filepath.Join(t.TempDir(), "upstream.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw})
	if err := os.WriteFile(caPath, cert, 0600); err != nil {
		t.Fatal(err)
	}

	tape := "http.tape.yaml"
	rules := []string{"http-delay"}
	if *smokeSSE {
		tape = "http-sse.tape.yaml"
		rules = append(rules, "sse-cut")
	}
	cmdArgs := []string{"exec", "--tls", "--json", "--timeout", "30s", "--tape", tape,
		"--target", upstream.URL, "--upstream-ca", caPath, "--"}
	cmd := exec.Command(args[0], append(cmdArgs, args[1:]...)...)
	out, err := cmd.Output()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			t.Fatalf("exec: %v\n%s\n%s", err, out, e.Stderr)
		}
		t.Fatal(err)
	}
	var report struct {
		OK     bool `json:"ok"`
		Faults []struct {
			RuleID string `json:"rule_id"`
			Count  int    `json:"count"`
		} `json:"faults_triggered"`
	}
	if err := json.Unmarshal(out, &report); err != nil || !report.OK {
		t.Fatalf("invalid or failed exec report: %v\n%s", err, out)
	}
	counts := make(map[string]int)
	for _, fault := range report.Faults {
		counts[fault.RuleID] += fault.Count
	}
	for _, rule := range rules {
		if counts[rule] < 1 {
			t.Errorf("%s applied %d times, want at least 1\n%s", rule, counts[rule], out)
		}
	}
}
