package integration_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGD2413ActionReleaseCurlDisablesConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses POSIX executable shims")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	manifest, err := os.ReadFile("../action.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, step, found := strings.Cut(string(manifest), "    - name: Resolve version\n")
	step, _, _ = strings.Cut(step, "\n    - name:")
	_, script, hasRun := strings.Cut(step, "      run: |\n")
	if !found || !hasRun {
		t.Fatal("missing version-resolution script")
	}
	script = strings.TrimPrefix(script, "        ")
	script = strings.ReplaceAll(script, "\n        ", "\n")
	dir := t.TempDir()
	shim := `#!/bin/sh
if [ "$1" != -q ]; then
    echo 'curl configuration was not disabled as the first argument' >&2; exit 1
fi
while [ "$#" -gt 0 ]; do
    if [ "$1" = -o ]; then output=$2; fi
    shift
done
if [ "$INPUT_VERSION" = latest ]; then
    printf '%s' '{"tag_name":"v2.4.13"}' > "$output"
    printf '%s' 200
else
    printf '%s' '[{"tag_name":"v2.4.13"}]' > "$output"
fi
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"v2", "latest"} {
		t.Run(version, func(t *testing.T) {
			runnerTemp := t.TempDir()
			output := filepath.Join(runnerTemp, "output")
			cmd := exec.CommandContext(t.Context(), bash, "-c", script)
			cmd.Env = append(cmd.Environ(), "PATH="+dir+":"+os.Getenv("PATH"),
				"INPUT_VERSION="+version, "RUNNER_TEMP="+runnerTemp, "GITHUB_OUTPUT="+output,
				"GH_TOKEN="+"fake-"+"release-token")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("resolve release: %v\n%s", err, out)
			}
			data, err := os.ReadFile(output)
			if err != nil || string(data) != "ref="+version+"\ntag=v2.4.13\n" {
				t.Fatalf("unexpected release output %q: %v", data, err)
			}
		})
	}
}
