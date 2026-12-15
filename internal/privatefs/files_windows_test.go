package privatefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsTokenOwner(t *testing.T) {
	owner, err := tokenOwnerSID()
	if err != nil {
		t.Fatal(err)
	}
	if !owner.IsValid() {
		t.Fatal("默认所有者 SID 无效")
	}
	// 用三个不同的 SID 验证规则，不依赖测试进程是否已提权。
	user, err := windows.StringToSid("S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatal(err)
	}
	admins, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		t.Fatal(err)
	}
	other, err := windows.StringToSid("S-1-5-21-1-2-3-1002")
	if err != nil {
		t.Fatal(err)
	}
	if !allowedOwner(user, user, admins) || !allowedOwner(admins, user, admins) ||
		allowedOwner(other, user, admins) || allowedOwner(admins, user, user) ||
		allowedOwner(nil, user, admins) {
		t.Fatal("仅允许当前令牌的用户或默认所有者")
	}
}

func TestWindowsCreateOnlyCollision(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, "pending")
	path := filepath.Join(dir, "existing")
	if err := os.WriteFile(tmp, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	// 模拟存在性检查结束后、实际提交前，另一个进程已创建目标。
	err := commit(tmp, path, true)
	if !errors.Is(err, os.ErrExist) || !os.IsExist(err) {
		t.Fatalf("未返回可识别的文件已存在错误，得到 %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "original" {
		t.Fatal("并发创建覆盖了已有文件")
	}
}
