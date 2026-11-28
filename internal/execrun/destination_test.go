package execrun

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDestinationPinsParentAndPreservesSymlinkDotDot(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"actual/child", "other"} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "actual/child"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDestination(filepath.Join(dir, "link") + "/../result")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := os.Rename(filepath.Join(dir, "actual"), filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "other"), filepath.Join(dir, "actual")); err != nil {
		t.Fatal(err)
	}
	if err := d.Write([]byte("safe")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "moved/result"))
	if err != nil || string(got) != "safe" {
		t.Fatalf("pinned output: %q %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "actual/result")); !os.IsNotExist(err) {
		t.Fatalf("replacement directory modified: %v", err)
	}
}

func TestDestinationDetectsAliases(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "real/child"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real/child"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	a, err := OpenDestination(filepath.Join(dir, "link") + "/../out")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := OpenDestination(filepath.Join(dir, "real/out"))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	same, err := a.Same(b)
	if err != nil || !same {
		t.Fatalf("alias not detected: %v %v", same, err)
	}
}

func TestOpenDestinationInConfinement(t *testing.T) {
	base, outside := t.TempDir(), t.TempDir()
	dir := filepath.Join(base, "work")
	for _, sub := range []string{"a", "sub"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(outside, "original.yaml")
	if err := os.WriteFile(target, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	for link, dest := range map[string]string{"escape": outside, "a/escape": outside, "link.yaml": target, "local": "sub"} {
		if err := os.Symlink(dest, filepath.Join(dir, link)); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, path := range []string{
		"../x.yaml", "a/../../x.yaml", filepath.Join(outside, "outside.yaml"),
		"escape/outside.yaml", "a/escape/x.yaml", "link.yaml", "local/out.yaml",
		"sub/../out.yaml", "sub", "sub/", "sub/.", "", ".", "out\x00.yaml",
	} {
		if d, err := OpenDestinationIn(root, path); err == nil {
			d.Close()
			t.Errorf("accepted path %q", path)
		}
	}
	for _, path := range []string{filepath.Join(base, "x.yaml"), filepath.Join(outside, "x.yaml"), filepath.Join(outside, "outside.yaml")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("unexpected outside file %q: %v", path, err)
		}
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "original" {
		t.Errorf("outside file changed: %q, %v", got, err)
	}
	d, err := OpenDestinationIn(root, "sub/out.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.Write([]byte("recording")); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "sub", "out.yaml")); err != nil || string(got) != "recording" {
		t.Fatalf("nested recording: %q, %v", got, err)
	}
}
