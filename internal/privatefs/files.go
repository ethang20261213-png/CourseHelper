// Package privatefs 管理仅限当前用户读取的配置、缓存和日志。
package privatefs

import (
	"errors"
	"os"
	"path/filepath"
)

var errUnsafe = errors.New("文件类型或访问权限不安全")

func check(path string, dir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.IsDir() != dir || (!dir && !info.Mode().IsRegular()) {
		return errUnsafe
	}
	return checkOwner(path, info)
}

func Directory(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	if err := check(path, true); err != nil {
		return err
	}
	return restrict(path, 0700)
}

func Tighten(path string) error {
	if err := check(path, false); err != nil {
		return err
	}
	return restrict(path, 0600)
}

// ReadKey 在读取前确认已有降级密钥的访问权限。
func ReadKey(path string) ([]byte, error) {
	if err := check(path, false); err != nil {
		return nil, err
	}
	if err := verify(path, 0600); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

func Append(path string) (*os.File, error) {
	if err := check(path, false); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	if err := Tighten(path); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Write 使用同目录临时文件提交。createOnly 用于永远不能覆盖的主密钥。
func Write(path string, data []byte, createOnly bool) error {
	if err := check(path, false); err == nil {
		if createOnly {
			return os.ErrExist
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".coursehelper-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = restrict(tmp, 0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = commit(tmp, path, createOnly); err != nil {
		return err
	}
	return verify(path, 0600)
}
