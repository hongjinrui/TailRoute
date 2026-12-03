package main

import (
	"errors"
	"io/fs"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func trustedProductionSID(s string) bool { return s == "S-1-5-18" || s == "S-1-5-32-544" }
func verifyProductionACL(dir string) error {
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		attrs, e := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
		if e != nil {
			return e
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("production state contains reparse point")
		}
		sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if e != nil {
			return e
		}
		owner, _, e := sd.Owner()
		if e != nil || owner == nil || !trustedProductionSID(owner.String()) {
			return errors.New("production state owner is untrusted")
		}
		control, _, e := sd.Control()
		if e != nil {
			return e
		}
		if path == dir && control&windows.SE_DACL_PROTECTED == 0 {
			return errors.New("production state ACL must be protected")
		}
		acl, _, e := sd.DACL()
		if e != nil || acl == nil || acl.AceCount == 0 {
			return errors.New("production state ACL unavailable")
		}
		for i := uint32(0); i < uint32(acl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if e = windows.GetAce(acl, i, &ace); e != nil {
				return e
			}
			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
				return errors.New("unsupported production state ACE")
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.IsValid() || !trustedProductionSID(sid.String()) {
				return errors.New("production state grants another account access")
			}
		}
		return nil
	})
}

func ownProcessStartedUTC() (string, error) {
	var created, exited, kernel, user windows.Filetime
	err := windows.GetProcessTimes(windows.CurrentProcess(), &created, &exited, &kernel, &user)
	if err != nil {
		return "", err
	}
	return time.Unix(0, created.Nanoseconds()).UTC().Format(time.RFC3339Nano), nil
}

func verifyNoReparseAncestors(path string) error {
	for cursor := path; ; cursor = filepath.Dir(cursor) {
		p, e := windows.UTF16PtrFromString(cursor)
		if e != nil {
			return e
		}
		attrs, e := windows.GetFileAttributes(p)
		if e != nil {
			return e
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("state ancestor contains reparse point")
		}
		if filepath.Dir(cursor) == cursor {
			break
		}
	}
	return nil
}
