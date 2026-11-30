package integration_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGD2411ActionIsolatesReleaseResolution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses POSIX executable shims")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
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
	workspace, runnerTemp := t.TempDir(), t.TempDir()
	for name, content := range map[string]string{
		"curl": `#!/bin/sh
IFS= read -r header
if [ "$header" != "Authorization: Bearer test-$INPUT_VERSION" ]; then
    echo 'release fetch lost authentication' >&2; exit 1
fi
while [ "$1" != -o ]; do shift; done
if [ "$INPUT_VERSION" = latest ]; then
    printf '%s' '{"tag_name":"v2.4.11"}' > "$2"
    printf '%s' 200
else
    printf '%s' '[{"tag_name":"v2.4.9"},{"tag_name":"v2.4.11"},{"tag_name":"v2.4.12","draft":true}]' > "$2"
fi
`,
		"python3": `#!/bin/sh
if [ "$PWD" != "$RUNNER_TEMP" ] || [ "$1" != -I ]; then
    echo 'release parser is not isolated' >&2
    exit 1
fi
if [ "${GH_TOKEN+x}" = x ]; then
    echo 'release parser inherited GH_TOKEN' >&2
    exit 1
fi
exec "$TEST_PYTHON" "$@"
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(runnerTemp, "output")
	for _, version := range []string{"v2", "latest"} {
		t.Run(version, func(t *testing.T) {
			if err := os.WriteFile(output, nil, 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), bash, "-c", script)
			cmd.Dir = workspace
			cmd.Env = append(cmd.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "TEST_PYTHON="+python,
				"INPUT_VERSION="+version, "RUNNER_TEMP="+runnerTemp, "GITHUB_OUTPUT="+output, "GH_TOKEN=test-"+version)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("resolve release: %v\n%s", err, out)
			}
			data, err := os.ReadFile(output)
			if err != nil || string(data) != "ref="+version+"\ntag=v2.4.11\n" {
				t.Fatalf("unexpected release output %q: %v", data, err)
			}
		})
	}
}
