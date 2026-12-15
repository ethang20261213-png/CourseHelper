package privatefs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRestrictedFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := Directory(dir); err != nil {
		t.Fatal(err)
	}
	if err := verify(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "data")
	if err := Write(path, []byte("a"), true); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("b"), true); err == nil {
		t.Fatal("不应覆盖已有密钥")
	}
	if b, err := ReadKey(path); err != nil || string(b) != "a" {
		t.Fatal("原件未保留")
	}
	if err := Write(path, []byte("c"), false); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadKey(path); err != nil || string(b) != "c" {
		t.Fatal("替换失败")
	}
	if err := Write(dir, nil, false); err == nil {
		t.Fatal("目录不应被当作普通文件")
	}
	if err := os.Symlink(path, path+".link"); err == nil {
		if err := Write(path+".link", []byte("x"), false); err == nil {
			t.Fatal("接受了符号链接")
		}
	}
}

func TestTightenExistingCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "course.json")
	if err := os.WriteFile(path, []byte("preserve"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := Tighten(path); err != nil {
		t.Fatal(err)
	}
	if err := verify(path, 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "preserve" {
		t.Fatal("收紧权限不应改变原有缓存")
	}
}
