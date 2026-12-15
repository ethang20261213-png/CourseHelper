//go:build !windows

package privatefs

import (
	"os"
	"path/filepath"
	"syscall"
)

func checkOwner(_ string, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || (!info.IsDir() && stat.Nlink != 1) {
		return errUnsafe
	}
	return nil
}

func verify(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != mode {
		return errUnsafe
	}
	return nil
}

func restrict(path string, mode os.FileMode) error {
	if err := verify(path, mode); err == nil {
		return nil
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	return verify(path, mode)
}

func commit(tmp, path string, createOnly bool) error {
	if createOnly {
		if err := os.Link(tmp, path); err != nil {
			return err
		}
		if err := os.Remove(tmp); err != nil {
			return err
		}
	} else if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
