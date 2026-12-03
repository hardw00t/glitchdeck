//go:build windows

package tlsmitm

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var caAdvapi = syscall.NewLazyDLL("advapi32.dll")
var caGetSecurityInfo = caAdvapi.NewProc("GetSecurityInfo")
var caGetAce = caAdvapi.NewProc("GetAce")
var caConvertSD = caAdvapi.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")

type caACL struct {
	Revision byte
	Sbz1     byte
	Size     uint16
	AceCount uint16
	Sbz2     uint16
}
type caACE struct {
	Type  byte
	Flags byte
	Size  uint16
	Mask  uint32
	SID   uint32
}

func caUserSID() (string, error) {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String()
}

func caSecurityAttributes(directory bool) (*syscall.SecurityAttributes, syscall.Handle, error) {
	user, err := caUserSID()
	if err != nil {
		return nil, 0, err
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	sddl, err := syscall.UTF16PtrFromString("O:" + user + "D:P(A;" + flags + ";FA;;;" + user + ")(A;" + flags + ";FA;;;SY)(A;" + flags + ";FA;;;BA)")
	if err != nil {
		return nil, 0, err
	}
	var sd uintptr
	r, _, e := caConvertSD.Call(uintptr(unsafe.Pointer(sddl)), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 {
		return nil, 0, e
	}
	return &syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: sd}, syscall.Handle(sd), nil
}

func makeCADir(path string) error {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa, sd, err := caSecurityAttributes(true)
	if err != nil {
		return err
	}
	defer syscall.LocalFree(sd)
	err = syscall.CreateDirectory(p, sa)
	if err == nil || errors.Is(err, syscall.ERROR_ALREADY_EXISTS) {
		return nil
	}
	if errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
		parent := filepath.Dir(path)
		if parent == path {
			return err
		}
		if err = makeCADir(parent); err != nil {
			return err
		}
		return makeCADir(path)
	}
	return err
}

func caOpen(path string, access uint32, directory bool) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	flags := uint32(syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	if directory {
		flags |= syscall.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := syscall.CreateFile(p, access|0x20000, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, flags, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: cannot verify ACL: %v", ErrInsecurePerms, err)
	}
	f := os.NewFile(uintptr(h), path)
	var info syscall.ByHandleFileInformation
	if err = syscall.GetFileInformationByHandle(h, &info); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: %v", ErrInsecurePerms, err)
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		f.Close()
		return nil, ErrInsecurePerms
	}
	kind, err := syscall.GetFileType(h)
	if err != nil || kind != syscall.FILE_TYPE_DISK {
		f.Close()
		return nil, ErrInsecurePerms
	}
	if err = caCheckHandle(h); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func caCheckHandle(h syscall.Handle) error {
	user, err := caUserSID()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInsecurePerms, err)
	}
	var owner *syscall.SID
	var acl *caACL
	var sd uintptr
	r, _, _ := caGetSecurityInfo.Call(uintptr(h), 1, 5, uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&acl)), 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 {
		return fmt.Errorf("%w: security descriptor error %d", ErrInsecurePerms, r)
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	if owner == nil || acl == nil {
		return ErrInsecurePerms
	}
	trustedSID := func(sid string) bool {
		return sid == user || sid == "S-1-5-18" || sid == "S-1-5-32-544"
	}
	ownerString, err := owner.String()
	if err != nil || !trustedSID(ownerString) {
		return ErrInsecurePerms
	}
	const inheritOnlyACE = 0x08
	const inheritableACE = 0x03
	const writeAccess = 0x500d0156 // Generic write/all, delete, DACL/owner, and file-specific writes.
	for i := uint16(0); i < acl.AceCount; i++ {
		var ace *caACE
		r, _, _ = caGetAce.Call(uintptr(unsafe.Pointer(acl)), uintptr(i), uintptr(unsafe.Pointer(&ace)))
		if r == 0 || ace == nil || ace.Size < 12 {
			return ErrInsecurePerms
		}
		if ace.Type == 1 {
			continue
		}
		if ace.Flags&inheritOnlyACE != 0 && (ace.Flags&inheritableACE == 0 || ace.Type == 0 && ace.Mask&writeAccess == 0) {
			continue
		}
		if ace.Type != 0 {
			return ErrInsecurePerms
		}
		sid := (*syscall.SID)(unsafe.Pointer(&ace.SID))
		name, err := sid.String()
		if err != nil || !trustedSID(name) {
			return ErrInsecurePerms
		}
	}
	return nil
}

func checkCADir(path string) error {
	f, err := caOpen(path, 0, true)
	if err != nil {
		return err
	}
	return f.Close()
}
func checkExistingCAKey(path string) error {
	f, err := caOpen(path, 0, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}
func readCAKey(path string) ([]byte, error) {
	f, err := caOpen(path, syscall.GENERIC_READ, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}
func writeCAKey(path string, data []byte) error {
	sa, sd, err := caSecurityAttributes(false)
	if err != nil {
		return err
	}
	defer syscall.LocalFree(sd)
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return err
	}
	name := filepath.Join(filepath.Dir(path), ".ca-"+hex.EncodeToString(random[:]))
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_WRITE|0x20000, 0, sa, syscall.CREATE_NEW, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), name)
	defer os.Remove(name)
	if err = caCheckHandle(h); err != nil {
		f.Close()
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}
