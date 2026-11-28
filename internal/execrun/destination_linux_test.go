package execrun

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestConfinedRecordingStagesAtWorkdirRoot(t *testing.T) {
	workdir := t.TempDir()
	path := filepath.Join("output", "tape.yaml")
	if err := os.Mkdir(filepath.Join(workdir, "output"), 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(workdir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	destination, err := OpenDestinationIn(root, path)
	if err != nil {
		t.Fatal(err)
	}
	defer destination.Close()

	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if _, err := syscall.InotifyAddWatch(fd, workdir, syscall.IN_CREATE); err != nil {
		t.Fatal(err)
	}
	if err := destination.Write([]byte("recording")); err != nil {
		t.Fatal(err)
	}
	var event [1024]byte
	if n, err := syscall.Read(fd, event[:]); err != nil || n == 0 {
		t.Fatalf("no staging file created at workdir root: %v", err)
	}
	if data, err := root.ReadFile(path); err != nil || string(data) != "recording" {
		t.Fatalf("published data = %q, err = %v", data, err)
	}
}
