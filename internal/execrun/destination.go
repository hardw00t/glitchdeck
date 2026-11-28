package execrun

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Destination retains the supplied parent directory across child execution.
type Destination struct {
	root       *os.Root
	name       string
	scope      *os.Root
	scopedPath string
}

func OpenDestination(path string) (*Destination, error) {
	return openDestination(path, os.OpenRoot)
}

// OpenDestinationIn pins an output parent resolved within root.
func OpenDestinationIn(root *os.Root, path string) (*Destination, error) {
	if !filepath.IsLocal(path) {
		return nil, fs.ErrInvalid
	}
	destination, err := openDestination(path, root.OpenRoot)
	if err != nil {
		return nil, err
	}
	destination.scope, destination.scopedPath = root, path
	return destination, nil
}

func openDestination(path string, openRoot func(string) (*os.Root, error)) (*Destination, error) {
	parent, name := filepath.Split(path)
	if parent == "" {
		parent = "."
	}
	if name == "" || name == "." || name == ".." || !filepath.IsLocal(name) {
		return nil, fs.ErrInvalid
	}
	root, err := openRoot(parent)
	if err != nil {
		return nil, err
	}
	return &Destination{root: root, name: name}, nil
}

func (d *Destination) Close() error { return d.root.Close() }

func (d *Destination) Same(other *Destination, input ...os.FileInfo) (bool, error) {
	a, err := d.root.Stat(".")
	if err != nil {
		return false, err
	}
	b, err := other.root.Stat(".")
	if err != nil {
		return false, err
	}
	if os.SameFile(a, b) && (d.name == other.name || (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && strings.EqualFold(d.name, other.name)) {
		return true, nil
	}
	a, err = d.root.Stat(d.name)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if a == nil {
		return false, nil
	}
	if len(input) != 0 && input[0] != nil && os.SameFile(a, input[0]) {
		return true, nil
	}
	b, err = other.root.Stat(other.name)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// Resolve escaping links relative to the pinned parent on Linux.
		if link, linkErr := other.root.Readlink(other.name); linkErr == nil {
			if filepath.IsAbs(link) {
				b, err = os.Stat(link)
			} else if runtime.GOOS == "linux" {
				parent, openErr := other.root.Open(".")
				if openErr == nil {
					b, err = os.Stat("/proc/self/fd/" + fmt.Sprint(parent.Fd()) + "/" + link)
					parent.Close()
				}
			} else {
				pinned, pinErr := other.root.Stat(".")
				before, beforeErr := os.Stat(other.root.Name())
				if pinErr == nil && beforeErr == nil && os.SameFile(pinned, before) {
					b, err = os.Stat(other.root.Name() + string(os.PathSeparator) + link)
					after, afterErr := os.Stat(other.root.Name())
					if afterErr != nil || !os.SameFile(pinned, after) {
						b, err = nil, fs.ErrInvalid
					}
				} else {
					b, err = nil, fs.ErrInvalid
				}
			}
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	return a != nil && b != nil && os.SameFile(a, b), nil
}

func (d *Destination) Write(data []byte) error {
	if d.scope != nil {
		original, err := d.root.Stat(".")
		if err != nil {
			return err
		}
		current, err := d.scope.Stat(filepath.Dir(d.scopedPath))
		if err != nil {
			return err
		}
		if !os.SameFile(original, current) {
			return fs.ErrInvalid
		}
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	name := ".glitchdeck-" + hex.EncodeToString(token[:])
	staging := d.root
	if d.scope != nil {
		staging = d.scope
	}
	file, err := staging.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer staging.Remove(name)
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	if d.scope != nil {
		return d.scope.Rename(name, d.scopedPath)
	}
	return d.root.Rename(name, d.name)
}
