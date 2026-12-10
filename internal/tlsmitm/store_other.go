//go:build !windows

package tlsmitm

import (
	"errors"
	"os"
)

func makeCADir(path string) error               { return os.MkdirAll(path, 0700) }
func checkExistingCAKey(string) error           { return nil }
func writeCAKey(path string, data []byte) error { return atomicWrite(path, data, 0600) }
func checkCADir(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return ErrInsecurePerms
	}
	return nil
}
func readCAKey(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("CA key must be a regular file")
	}
	if st.Mode().Perm()&0077 != 0 {
		return nil, ErrInsecurePerms
	}
	return os.ReadFile(path)
}
