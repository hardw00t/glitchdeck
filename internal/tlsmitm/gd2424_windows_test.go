//go:build windows

package tlsmitm

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"
)

func gd2424SetDACL(t *testing.T, path, sddl string) {
	t.Helper()
	if err := gd2424SetSecurity(path, sddl, 4); err != nil {
		t.Fatal(err)
	}
}

func gd2424SetSecurity(path, sddl string, information uintptr) error {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	s, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	var sd uintptr
	convert := syscall.NewLazyDLL("advapi32.dll").NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	r, _, e := convert.Call(uintptr(unsafe.Pointer(s)), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 {
		return e
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	set := syscall.NewLazyDLL("advapi32.dll").NewProc("SetFileSecurityW")
	r, _, e = set.Call(uintptr(unsafe.Pointer(p)), information, sd)
	if r == 0 {
		return e
	}
	return nil
}

func TestGD2424NewDirectoryAndKeyArePrivate(t *testing.T) {
	parent := t.TempDir()
	gd2424SetDACL(t, parent, "D:P(A;OICI;FA;;;WD)")
	s := Store{Dir: filepath.Join(parent, "ca")}
	if _, err := s.Init(false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err != nil {
		t.Fatal(err)
	}
}

func TestGD2424CAStoreIgnoresInheritOnlyGrant(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	user, err := caUserSID()
	if err != nil {
		t.Fatal(err)
	}
	gd2424SetDACL(t, s.Dir, "D:P(A;;FA;;;"+user+")(A;OIIO;FR;;;WD)")
	if _, err := s.Init(false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err != nil {
		t.Fatal(err)
	}
}

func TestGD2424CAStoreAcceptsAdministratorsOwner(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "ca")}
	if err := makeCADir(s.Dir); err != nil {
		t.Fatal(err)
	}
	const ownerSecurityInformation = 1
	const invalidOwner = syscall.Errno(1307)
	if err := gd2424SetSecurity(s.Dir, "O:BA", ownerSecurityInformation); err != nil {
		if errors.Is(err, invalidOwner) || errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
			t.Skipf("token cannot assign BUILTIN\\Administrators ownership: %v", err)
		}
		t.Fatal(err)
	}
	if _, err := s.Init(false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err != nil {
		t.Fatal(err)
	}
}

func TestGD2424RejectsUnsafeDACL(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "ca")}
	if _, err := s.Init(false); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(s.Dir, "ca-key.pem")
	original, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	user, err := caUserSID()
	if err != nil {
		t.Fatal(err)
	}
	for _, rights := range []string{"FR", "FW"} {
		gd2424SetDACL(t, key, "D:P(A;;FA;;;"+user+")(A;;"+rights+";;;WD)")
		if _, err := s.Load(); !errors.Is(err, ErrInsecurePerms) {
			t.Fatalf("Load key granting %s: %v", rights, err)
		}
		if _, err := s.Init(true); !errors.Is(err, ErrInsecurePerms) {
			t.Fatalf("Init key granting %s: %v", rights, err)
		}
		after, err := os.ReadFile(key)
		if err != nil || string(after) != string(original) {
			t.Fatalf("force modified key: %v", err)
		}
	}
	gd2424SetDACL(t, s.Dir, "D:P(A;OICI;FA;;;WD)")
	if _, err := s.Load(); !errors.Is(err, ErrInsecurePerms) {
		t.Fatalf("Load unsafe directory: %v", err)
	}
	if _, err := s.Init(true); !errors.Is(err, ErrInsecurePerms) {
		t.Fatalf("Init unsafe directory: %v", err)
	}
}

func TestGD2424RejectsKeyReparsePoint(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "ca")}
	if _, err := s.Init(false); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(s.Dir, "ca-key.pem")
	if err := os.Rename(key, key+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(key+".original", key); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrInsecurePerms) {
		t.Fatalf("Load symlink: %v", err)
	}
	if _, err := s.Init(true); !errors.Is(err, ErrInsecurePerms) {
		t.Fatalf("Init symlink: %v", err)
	}
}
