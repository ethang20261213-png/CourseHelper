package config

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ethang20261213-png/CourseHelper/internal/privatefs"
	"github.com/zalando/go-keyring"
)

const service = "CourseHelper"

type keyStore struct {
	get     func(string, string) (string, error)
	set     func(string, string, string) error
	del     func(string, string) error
	timeout time.Duration
	busy    chan struct{}
}

var systemKeys = &keyStore{
	get: keyring.Get, set: keyring.Set, del: keyring.Delete,
	timeout: 2 * time.Second, busy: make(chan struct{}, 1),
}

type secretKey struct {
	source string
	key    []byte
}

var errKey = errors.New("凭据密钥不可用，请恢复原密钥或解锁系统密钥环，原配置已保留")

// 系统接口不可取消。最多允许一个未结束调用，超时结果不会交给下一次调用。
func (s *keyStore) call(fn func() (string, error), lateSuccess func()) (string, error) {
	select {
	case s.busy <- struct{}{}:
	default:
		return "", errKey
	}
	type result struct {
		value string
		err   error
	}
	// 无缓冲交接保证正常接收和超时回收互斥，只有接手的一方释放 busy。
	done := make(chan result)
	abandoned := make(chan struct{})
	timer := time.NewTimer(s.timeout)
	defer timer.Stop()
	go func() {
		v, err := fn()
		select {
		case done <- result{v, err}:
			// 调用方已接收结果。
		case <-abandoned:
			if err == nil && lateSuccess != nil {
				lateSuccess()
			}
			<-s.busy
		}
	}()
	select {
	case r := <-done:
		<-s.busy
		return r.value, r.err
	case <-timer.C:
		close(abandoned)
		return "", errKey
	}
}

func decodeKey(raw string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(raw))
	if err != nil || len(b) != 32 {
		return nil, errKey
	}
	return b, nil
}

// ErrKeyLocation 表示密钥目录与程序目录或工作目录冲突。
var ErrKeyLocation = errors.New("密钥目录冲突")

// 包含目录本身。使用相对路径按目录边界判断，不把同名前缀当作父目录。
func containsDir(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && (rel == "." || filepath.IsLocal(rel))
}

func checkKeyLocation(realDir, realHome string, bases ...string) error {
	for _, base := range bases {
		real, err := filepath.EvalSymlinks(base)
		if err != nil {
			return err
		}
		// 家目录例外仅适用于它是密钥目录的严格祖先，反方向始终禁止。
		if containsDir(realDir, real) {
			return fmt.Errorf("%w：程序或工作目录不可位于隔离密钥目录内", ErrKeyLocation)
		}
		if containsDir(real, realDir) && real != realHome {
			return fmt.Errorf("%w：隔离密钥不可存放在程序或工作目录下", ErrKeyLocation)
		}
	}
	return nil
}

func keyPath() (string, error) {
	root, err := os.UserConfigDir()
	if err != nil || !filepath.IsAbs(root) {
		return "", errKey
	}
	dir := filepath.Join(root, service)
	cwd, err := os.Getwd()
	if err != nil {
		return "", errKey
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	realDir := filepath.Join(realRoot, service)
	exe, err := os.Executable()
	if err != nil {
		return "", errKey
	}
	// 无法解析家目录时不授予例外，独立的系统配置目录仍可使用。
	var realHome string
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		if resolved, err := filepath.EvalSymlinks(home); err == nil {
			realHome = resolved
		}
	}
	if err := checkKeyLocation(realDir, realHome, cwd, filepath.Dir(exe)); err != nil {
		return "", err
	}
	if err := privatefs.Directory(dir); err != nil {
		return "", err
	}
	return filepath.Join(dir, "master.key"), nil
}

func fileKey(create bool) ([]byte, error) {
	path, err := keyPath()
	if err != nil {
		return nil, err
	}
	b, err := privatefs.ReadKey(path)
	if os.IsNotExist(err) && create {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		encoded := base64.StdEncoding.EncodeToString(key)
		if err := privatefs.Write(path, []byte(encoded), true); err != nil && !os.IsExist(err) {
			return nil, err
		}
		b, err = privatefs.ReadKey(path)
	}
	if err != nil {
		return nil, errKey
	}
	return decodeKey(string(b))
}

func (s *keyStore) read(source string) ([]byte, error) {
	if source == "v2:file" {
		return fileKey(false)
	}
	id, ok := strings.CutPrefix(source, "v2:kr:")
	if !ok || len(id) != 32 {
		return nil, errKey
	}
	if _, err := hex.DecodeString(id); err != nil {
		return nil, errKey
	}
	v, err := s.call(func() (string, error) { return s.get(service, id) }, nil)
	if err != nil {
		return nil, errKey
	}
	return decodeKey(v)
}

func (s *keyStore) create() (*secretKey, error) {
	// 每次新建使用独立的随机槽名，超时回收只处理本次写入。
	buf := make([]byte, 48)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	id, key := hex.EncodeToString(buf[:16]), buf[16:]
	source := "v2:kr:" + id
	encoded := base64.StdEncoding.EncodeToString(key)
	_, err := s.call(func() (string, error) {
		return "", s.set(service, id, encoded)
	}, func() {
		if got, err := s.get(service, id); err == nil && got == encoded {
			_ = s.del(service, id)
		}
	})
	if err == nil {
		got, readErr := s.read(source)
		if readErr == nil && bytes.Equal(key, got) {
			return &secretKey{source, got}, nil
		}
	}
	fmt.Fprintln(os.Stderr, "【安全警告】系统密钥环不可用或校验失败，将使用用户配置目录下的隔离密钥。请勿分享或删除该密钥。")
	b, err := fileKey(true)
	if err != nil {
		return nil, err
	}
	return &secretKey{"v2:file", b}, nil
}
