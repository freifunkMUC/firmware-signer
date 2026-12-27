package keysource

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// readKeyFile checks the open file, not its name, so nothing can be swapped in between.
func readKeyFile(path string, buf []byte) (int, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return 0, fmt.Errorf("key file: %w", err)
	}
	f, err := os.Open(abs)
	if err != nil {
		return 0, fmt.Errorf("key file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, fmt.Errorf("key file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return 0, fmt.Errorf("key file %s is not a regular file", abs)
	}
	if err := checkAccess(windows.Handle(f.Fd()), abs); err != nil {
		return 0, err
	}
	n, err := readFull(f, buf)
	if err != nil {
		return 0, fmt.Errorf("read key file: %w", err)
	}
	return n, nil
}

// checkAccess wants a file that belongs to this user and gives nobody else any right. The system and administrators
// are exempt: they can read everything anyway, and Windows lists them on every file of a user.
func checkAccess(h windows.Handle, path string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("key file: %w", err)
	}
	trusted := []*windows.SID{user.User.Sid}
	for _, kind := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
		sid, err := windows.CreateWellKnownSid(kind)
		if err != nil {
			return fmt.Errorf("key file: %w", err)
		}
		trusted = append(trusted, sid)
	}
	isTrusted := func(sid *windows.SID) bool {
		for _, t := range trusted {
			if sid.Equals(t) {
				return true
			}
		}
		return false
	}

	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("key file %s: cannot read who may access it: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !isTrusted(owner) {
		return fmt.Errorf("key file %s belongs to another user: use your own file", path)
	}
	open := fmt.Errorf("key file %s is accessible to others: fix with icacls \"%s\" /inheritance:r /grant:r \"*%s:F\"", path, path, user.User.Sid)
	acl, _, err := sd.DACL()
	if err != nil || acl == nil { // without a list everybody may do everything
		return open
	}
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return fmt.Errorf("key file %s: cannot read who may access it: %w", path, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if !isTrusted((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
				return open
			}
		default: // conditional and other rare kinds: refuse what is not understood
			return open
		}
	}
	return nil
}
