package execrun

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD2411InheritedCertDiagnosticOmitsPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private-cert-path")
	t.Setenv("SSL_CERT_FILE", path)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	inheritedCerts("SSL_CERT_FILE", nil)
	os.Stderr = old
	w.Close()
	data, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); got != "ca: ignoring unreadable inherited SSL_CERT_FILE\n" || strings.Contains(got, path) {
		t.Fatalf("unsafe diagnostic: %q", got)
	}
}
