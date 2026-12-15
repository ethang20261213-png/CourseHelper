package config

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func sandbox(t *testing.T) *Config {
	t.Helper()
	keyring.MockInit()
	old, err := os.Getwd()
	must(t, err)
	work, home := t.TempDir(), t.TempDir()
	must(t, os.Chdir(work))
	t.Cleanup(func() { must(t, os.Chdir(old)) })
	for _, k := range []string{"XDG_CONFIG_HOME", "HOME", "AppData"} {
		t.Setenv(k, home)
	}
	for _, k := range []string{"CH_CAS_PASSWORD", "CH_NEWJW_PASSWORD", "CH_SMTP_PASSWORD"} {
		t.Setenv(k, "")
	}
	c, err := LoadConfig()
	must(t, err)
	return c
}

func randomKey(t *testing.T) *secretKey {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	must(t, err)
	return &secretKey{"v2:file", b}
}

func rawConfig(t *testing.T) []byte {
	b, err := os.ReadFile(configPath)
	must(t, err)
	return b
}

func TestAuthenticatedFields(t *testing.T) {
	k := randomKey(t)
	a, err := k.gcm()
	must(t, err)
	if a.NonceSize() != 12 {
		t.Fatal("随机数长度错误")
	}
	for _, f := range (&Config{}).fields() {
		v, err := k.seal("合成标记", f.name)
		must(t, err)
		v2, err := k.seal("合成标记", f.name)
		must(t, err)
		if v == v2 {
			t.Fatal("重复使用随机数")
		}
		_, data, err := parseSecret(v)
		must(t, err)
		got, err := k.open(data, f.name)
		must(t, err)
		if got != "合成标记" {
			t.Fatal("还原失败")
		}
		if _, err := k.open(data, f.name+".other"); err == nil {
			t.Fatal("允许跨字段使用")
		}
		b, err := base64.StdEncoding.DecodeString(data)
		must(t, err)
		b[len(b)-1] ^= 1
		if _, err := k.open(base64.StdEncoding.EncodeToString(b), f.name); err == nil {
			t.Fatal("未拒绝被修改的数据")
		}
	}
}

func TestMigrationOnceAndEnvironment(t *testing.T) {
	c := sandbox(t)
	for _, f := range c.fields() {
		*f.value = "disk-marker"
	}
	c.CrossGradeEnabled = "1"
	b, err := json.Marshal(c)
	must(t, err)
	must(t, os.WriteFile(configPath, b, 0644))
	for _, name := range []string{"CH_CAS_PASSWORD", "CH_NEWJW_PASSWORD", "CH_SMTP_PASSWORD"} {
		t.Setenv(name, "runtime-marker")
	}
	run, err := InitCfg()
	must(t, err)
	if run.CasLogin.Password != "runtime-marker" || run.NewjwLogin.Password != "runtime-marker" || run.SmtpEmail.Password != "runtime-marker" {
		t.Fatal("运行时覆盖未生效")
	}
	if err := SaveConfig(run); err == nil {
		t.Fatal("写入了运行副本")
	}
	before := rawConfig(t)
	if bytes.Contains(before, []byte("marker")) || bytes.Count(before, []byte("enc:v2:kr:")) != 5 {
		t.Fatal("未完全迁移")
	}
	stamp := time.Unix(1660000000, 0)
	must(t, os.Chtimes(configPath, stamp, stamp))
	_, err = InitCfg()
	must(t, err)
	fi, err := os.Stat(configPath)
	must(t, err)
	if !bytes.Equal(before, rawConfig(t)) || !fi.ModTime().Equal(stamp) {
		t.Fatal("稳定配置被重复写入")
	}
	run.Cookies.JSESSIONID = "updated"
	must(t, SaveCookies(run.Cookies))
	back, err := LoadConfig()
	must(t, err)
	if back.CasLogin.Password != "disk-marker" || back.SmtpEmail.Password != "disk-marker" ||
		back.NewjwLogin.Password != "disk-marker" || back.Cookies.JSESSIONID != "updated" ||
		back.CrossGradeEnabled != "1" || strings.Join(back.Course.Keys(), "|") != strings.Join(c.Course.Keys(), "|") {
		t.Fatal("回写改变了磁盘凭据或课程顺序")
	}
}

func TestMissingKeyAndUnknownCipherPreserveFile(t *testing.T) {
	c := sandbox(t)
	c.CasLogin.Password = "test-marker"
	must(t, SaveConfig(c))
	raw := rawConfig(t)
	keyring.MockInitWithError(errors.New("不可用"))
	if _, err := InitCfg(); err == nil || !bytes.Equal(rawConfig(t), raw) {
		t.Fatal("未保护原有密文")
	}
	root, err := os.UserConfigDir()
	must(t, err)
	if _, err := os.Stat(filepath.Join(root, service, "master.key")); !os.IsNotExist(err) {
		t.Fatal("读取已有密文时生成了新密钥")
	}
	for _, prefix := range []string{"enc:v9:", "enc:v1:", "enc:v2:file:"} {
		b := bytes.Replace(raw, []byte("enc:v2:kr:"), []byte(prefix), 1)
		must(t, os.WriteFile(configPath, b, 0600))
		if _, err := InitCfg(); err == nil || !bytes.Equal(b, rawConfig(t)) {
			t.Fatal("错误格式或丢失密钥后未保护原件")
		}
	}
}

func TestFallbackAndTimeout(t *testing.T) {
	sandbox(t)
	release := make(chan struct{})
	done := make(chan struct{})
	s := &keyStore{
		timeout: 20*time.Millisecond, busy: make(chan struct{}, 1),
		set: func(_, _, _ string) error { <-release; close(done); return nil },
		get: func(_, _ string) (string, error) { return "", errKey },
	}
	start := time.Now()
	k, err := s.create()
	close(release)
	<-done
	must(t, err)
	if time.Since(start) > time.Second || k.source != "v2:file" {
		t.Fatal("未及时降级")
	}
	root, err := os.UserConfigDir()
	must(t, err)
	path, err := keyPath()
	must(t, err)
	if path != filepath.Join(root, service, "master.key") {
		t.Fatal("密钥目录错误")
	}
	keyring.MockInitWithError(errKey)
	k2, err := systemKeys.create()
	must(t, err)
	if !bytes.Equal(k.key, k2.key) {
		t.Fatal("覆盖了已存在的文件密钥")
	}
	fake := &keyStore{timeout: time.Second, busy: make(chan struct{}, 1),
		set: func(_, _, _ string) error { return nil },
		get: func(_, _ string) (string, error) { return base64.StdEncoding.EncodeToString(make([]byte, 32)), nil },
	}
	k3, err := fake.create()
	must(t, err)
	if k3.source != "v2:file" || !bytes.Equal(k3.key, k.key) {
		t.Fatal("未拒绝读回不一致的密钥")
	}
	c, err := LoadConfig()
	must(t, err)
	c.CasLogin.Password = "local-marker"
	must(t, SaveConfig(c))
	c, err = LoadConfig()
	must(t, err)
	if c.CasLogin.Password != "local-marker" || !bytes.Contains(rawConfig(t), []byte("enc:v2:file:")) {
		t.Fatal("降级后无法读取")
	}
}

func TestOnlyQRWhenCASFirst(t *testing.T) {
	c := sandbox(t)
	must(t, c.Validate())
	c.CasLogin.Level, c.NewjwLogin.Level = "1", "0"
	if c.Validate() == nil {
		t.Fatal("非 CAS 优先时接受了空账号")
	}
	c.CasLogin.Level, c.NewjwLogin.Level = "0", "1"
	c.CasLogin.DingDingQrLoginEnabled = "0"
	if c.Validate() == nil {
		t.Fatal("关闭扫码后接受了空账号")
	}
}

func TestStaleConfigAndWrongKey(t *testing.T) {
	c := sandbox(t)
	c.CasLogin.Password = "disk-original"
	must(t, SaveConfig(c))
	stale, err := LoadConfig()
	must(t, err)
	c.CasLogin.Password = "disk-replaced"
	must(t, SaveConfig(c))
	current := rawConfig(t)
	if err := SaveConfig(stale); err == nil || !bytes.Equal(current, rawConfig(t)) {
		t.Fatal("旧副本覆盖了新配置")
	}
	id := strings.TrimPrefix(c.key.source, "v2:kr:")
	must(t, keyring.Set(service, id, base64.StdEncoding.EncodeToString(randomKey(t).key)))
	if _, err := InitCfg(); err == nil || !bytes.Equal(current, rawConfig(t)) {
		t.Fatal("错误密钥未阻止迁移")
	}
}

func TestTimeoutReadingExistingKey(t *testing.T) {
	c := sandbox(t)
	c.NewjwLogin.Password = "ephemeral-marker"
	must(t, SaveConfig(c))
	before := rawConfig(t)
	old := systemKeys
	wait := make(chan struct{})
	systemKeys = &keyStore{
		timeout: 20*time.Millisecond, busy: make(chan struct{}, 1),
		get: func(_, _ string) (string, error) { <-wait; return "", errKey },
		set: func(_, _, _ string) error { t.Error("不应新建密钥"); return errKey },
	}
	defer func() { close(wait); systemKeys = old }()
	if _, err := InitCfg(); err == nil || !bytes.Equal(before, rawConfig(t)) {
		t.Fatal("读取密钥超时后发生了回写")
	}
}

func TestLateKeyringWriteCleanup(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		setErr, getErr       error
		replaced, wantDelete bool
	}{
		{name: "owned", wantDelete: true},
		{name: "replaced", replaced: true},
		{name: "read-failed", getErr: errKey},
		{name: "write-failed", setErr: errKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sandbox(t)
			slots := map[string]string{"existing": "untouched"}
			release := make(chan struct{})
			var id string
			var reads, deletes int
			s := &keyStore{timeout: 20 * time.Millisecond, busy: make(chan struct{}, 1)}
			s.set = func(name, account, value string) error {
				<-release
				if name != service || len(account) != 32 {
					t.Error("写入目标异常")
				}
				id = account
				if tc.setErr == nil {
					slots[id] = value
					if tc.replaced {
						slots[id] = "replacement"
					}
				}
				return tc.setErr
			}
			s.get = func(name, account string) (string, error) {
				reads++
				if name != service || account != id || len(s.busy) != 1 {
					t.Error("未在互斥槽内核对本次写入")
				}
				return slots[account], tc.getErr
			}
			s.del = func(name, account string) error {
				deletes++
				if name != service || account != id || len(s.busy) != 1 {
					t.Error("删除范围或互斥状态异常")
				}
				delete(slots, account)
				return nil
			}
			k, err := s.create()
			close(release)
			select {
			case s.busy <- struct{}{}:
				<-s.busy
			case <-time.After(2 * time.Second):
				t.Fatal("延迟写入没有释放互斥槽")
			}
			must(t, err)
			if k.source != "v2:file" || slots["existing"] != "untouched" || id == "" {
				t.Fatal("未降级到文件或原有槽位异常")
			}
			if (tc.setErr == nil && reads != 1) || (tc.setErr != nil && reads != 0) {
				t.Fatal("归属核对次数异常")
			}
			_, exists := slots[id]
			if tc.wantDelete {
				if deletes != 1 || exists {
					t.Fatal("未精准回收孤儿槽位")
				}
			} else if deletes != 0 || exists != (tc.setErr == nil) || (tc.replaced && slots[id] != "replacement") {
				t.Fatal("误删或改写了未确认归属的槽位")
			}
		})
	}
}
