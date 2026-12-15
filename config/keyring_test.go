package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestKeyPathFromUserHome(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(name, home)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("AppData", filepath.Join(home, "AppData", "Roaming"))

	old, err := os.Getwd()
	must(t, err)
	must(t, os.Chdir(home))
	t.Cleanup(func() { must(t, os.Chdir(old)) })

	root, err := os.UserConfigDir()
	must(t, err)
	got, err := keyPath()
	must(t, err)
	if got != filepath.Join(root, service, "master.key") {
		t.Fatal("家目录启动时密钥未隔离到系统用户配置目录")
	}
	created, err := fileKey(true)
	must(t, err)
	loaded, err := fileKey(false)
	must(t, err)
	if len(created) != 32 || !bytes.Equal(created, loaded) {
		t.Fatal("家目录启动时未能复用隔离密钥")
	}
	if _, err := os.Lstat(filepath.Join(home, "master.key")); !os.IsNotExist(err) {
		t.Fatal("工作目录中不应创建密钥")
	}
}

func TestKeyDirectoryBoundaries(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	root := filepath.Join(home, ".config")
	keys := filepath.Join(root, service)
	child := filepath.Join(keys, "bin")
	app := filepath.Join(home, "app")
	sibling := keys + "-backup"
	for _, dir := range []string{child, app, sibling} {
		must(t, os.MkdirAll(dir, 0700))
	}

	for _, tc := range []struct {
		name, cwd, exeDir string
		allow             bool
	}{
		{"home-cwd", home, app, true},
		{"home-exe", app, home, true},
		{"both-home", home, home, true},
		{"sibling-prefix", app, sibling, true},
		{"cwd-is-key-dir", keys, app, false},
		{"exe-is-key-dir", home, keys, false},
		{"cwd-inside-keys", child, home, false},
		{"exe-inside-keys", app, child, false},
		{"keys-inside-cwd", root, app, false},
		{"keys-inside-exe", home, root, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkKeyLocation(keys, home, tc.cwd, tc.exeDir)
			if (err == nil) != tc.allow {
				t.Fatalf("目录隔离判断错误，期望允许=%t，错误=%v", tc.allow, err)
			}
		})
	}
	if checkKeyLocation(keys, keys, keys) == nil || checkKeyLocation(keys, child, child) == nil {
		t.Fatal("家目录例外不能放行密钥目录自身或其子目录")
	}
	if checkKeyLocation(keys, "", home) == nil {
		t.Fatal("无法确认家目录时不应放行重叠路径")
	}
	alias := filepath.Join(app, "linked")
	if err := os.Symlink(child, alias); err == nil && checkKeyLocation(keys, home, alias) == nil {
		t.Fatal("指向密钥目录内部的符号链接应被拒绝")
	}
}
