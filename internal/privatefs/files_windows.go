package privatefs

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func userSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid, nil
}

// TokenOwner 是令牌为新对象指定的默认所有者，提权时可能与 TokenUser 不同。
func tokenOwnerSID() (*windows.SID, error) {
	token := windows.GetCurrentProcessToken()
	var size uint32
	err := windows.GetTokenInformation(token, windows.TokenOwner, nil, 0, &size)
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, err
	}
	// TOKEN_OWNER 的首字段为指向同一返回缓冲区内 SID 的指针。
	if size < uint32(unsafe.Sizeof((*windows.SID)(nil))) {
		return nil, errUnsafe
	}
	buf := make([]byte, size)
	if err := windows.GetTokenInformation(token, windows.TokenOwner, &buf[0], size, &size); err != nil {
		return nil, err
	}
	owner := *(**windows.SID)(unsafe.Pointer(&buf[0]))
	if owner == nil || !owner.IsValid() {
		return nil, errUnsafe
	}
	return owner.Copy()
}

func allowedOwner(owner, user, defaultOwner *windows.SID) bool {
	return owner != nil && (owner.Equals(user) || owner.Equals(defaultOwner))
}

func checkOwner(path string, _ os.FileInfo) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attr, err := windows.GetFileAttributes(p)
	if err != nil || attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errUnsafe
	}
	sid, err := userSID()
	if err != nil {
		return err
	}
	defaultOwner, err := tokenOwnerSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || !allowedOwner(owner, sid, defaultOwner) {
		return errUnsafe
	}
	return nil
}

// 必须是受保护的 DACL，且只有一条当前用户完全控制的允许项。
func verify(path string, _ os.FileMode) error {
	if err := checkOwner(path, nil); err != nil {
		return err
	}
	user, err := userSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errUnsafe
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return errUnsafe
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil {
		return err
	}
	if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		ace.Header.AceFlags != 0 || ace.Mask != 0x1f01ff {
		return errUnsafe
	}
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if !sid.IsValid() || !sid.Equals(user) {
		return errUnsafe
	}
	return nil
}

func restrict(path string, mode os.FileMode) error {
	if err := verify(path, mode); err == nil {
		return nil
	}
	if err := checkOwner(path, nil); err != nil {
		return err
	}
	user, err := userSID()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.String() + ")")
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil); err != nil {
		return err
	}
	return verify(path, mode)
}

func commit(tmp, path string, createOnly bool) error {
	src, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if !createOnly {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	err = windows.MoveFileEx(src, dst, flags)
	if createOnly && (errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS)) {
		return &os.LinkError{Op: "rename", Old: tmp, New: path, Err: os.ErrExist}
	}
	return err
}
