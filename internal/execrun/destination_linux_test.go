package execrun

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestConfinedRecordingUsesPinnedParent(t *testing.T) {
	for _, tc := range []string{"read-only workdir", "replaced parent", "publish failure"} {
		t.Run(tc, func(t *testing.T) {
			workdir := t.TempDir()
			path := filepath.Join("output", "tape.yaml")
			parent := filepath.Join(workdir, "output")
			if err := os.Mkdir(parent, 0700); err != nil {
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

			switch tc {
			case "read-only workdir":
				t.Cleanup(func() {
					if err := os.Chmod(workdir, 0700); err != nil {
						t.Error(err)
					}
				})
				if err := os.Chmod(workdir, 0500); err != nil {
					t.Fatal(err)
				}
			case "replaced parent":
				if err := os.Rename(parent, filepath.Join(workdir, "original")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
			case "publish failure":
				if err := root.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}

			fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
			if err != nil {
				t.Fatal(err)
			}
			defer syscall.Close(fd)
			if _, err := syscall.InotifyAddWatch(fd, workdir, syscall.IN_CREATE); err != nil {
				t.Fatal(err)
			}

			err = destination.Write([]byte("recording"))
			switch tc {
			case "read-only workdir":
				if err != nil {
					t.Fatal(err)
				}
				if data, err := root.ReadFile(path); err != nil || string(data) != "recording" {
					t.Fatalf("published data = %q, err = %v", data, err)
				}
			case "replaced parent":
				if _, err := root.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("replacement parent received recording: %v", err)
				}
				if err == nil {
					data, err := root.ReadFile(filepath.Join("original", "tape.yaml"))
					if err != nil || string(data) != "recording" {
						t.Fatalf("pinned parent data = %q, err = %v", data, err)
					}
				}
			case "publish failure":
				if err == nil {
					t.Fatal("replaced the destination directory")
				}
			}
			var event [1024]byte
			if n, err := syscall.Read(fd, event[:]); !errors.Is(err, syscall.EAGAIN) {
				t.Errorf("unexpected staging event at workdir root: n=%d, err=%v", n, err)
			}
			if err := filepath.WalkDir(workdir, func(path string, entry os.DirEntry, err error) error {
				if err == nil && strings.HasPrefix(entry.Name(), ".glitchdeck-") {
					t.Errorf("staging file left behind: %s", path)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
