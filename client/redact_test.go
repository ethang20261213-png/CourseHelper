package client

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ethang20261213-png/CourseHelper/config"
	"github.com/ethang20261213-png/CourseHelper/log"
	"github.com/zalando/go-keyring"
)

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func isolated(t *testing.T) {
	old, err := os.Getwd()
	requireOK(t, err)
	requireOK(t, os.Chdir(t.TempDir()))
	t.Cleanup(func() {
		log.Close()
		requireOK(t, os.Chdir(old))
	})
}

func TestRedaction(t *testing.T) {
	h := http.Header{}
	for _, key := range []string{"Cookie", "Set-Cookie", "Authorization", "Proxy-Authorization", "Csrf-Key", "Csrf-Value"} {
		h.Add(key, "synthetic")
		h.Add(key, "second")
	}
	out := redactHeaders(h)
	for k := range h {
		if out.Get(k) != redacted || len(out.Values(k)) != 1 || h.Get(k) != "synthetic" {
			t.Fatal("请求头未脱敏或原请求被修改", k)
		}
	}
	values := url.Values{}
	for _, key := range []string{"Password", "passwd", "mm", "yhm", "mytoken", "ticket", "execution", "lt", "username", "captcha_code"} {
		values.Add(key, "synthetic")
	}
	form := redactForm(values.Encode())
	for k := range values {
		if form.Get(k) != redacted {
			t.Fatal("未覆盖表单字段", k)
		}
	}
	if redactForm("malformed=%xx") != nil {
		t.Fatal("解析失败未丢弃")
	}
}

func TestLogFiles(t *testing.T) {
	isolated(t)
	requireOK(t, log.Init(false))
	debug := filepath.Join("log_files", "debug.log")
	if _, err := os.Stat(debug); !os.IsNotExist(err) {
		t.Fatal("默认生成了调试文件")
	}
	log.Close()
	requireOK(t, log.Init(true))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "header-marker" {
			t.Error("真实请求被修改")
		}
		if r.Method == "POST" {
			b, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Contains(b, []byte("form-marker")) {
				t.Error("表单被修改")
			}
		}
		w.Header().Set("Set-Cookie", "id=cookie-marker")
		io.WriteString(w, "response-marker")
	}))
	defer srv.Close()
	c := NewClient(nil)
	h := map[string]string{"Authorization": "header-marker"}
	_, _, err := c.Get(srv.URL+"/path-marker?token=query-marker", h)
	requireOK(t, err)
	_, _, err = c.Post(srv.URL, "password=form-marker", h)
	requireOK(t, err)
	log.Error(&url.Error{Op: "Get", URL: srv.URL+"/url-marker", Err: io.EOF})
	cfg, err := config.LoadConfig()
	requireOK(t, err)
	cfg.CasLogin.Password, cfg.SmtpEmail.Password, cfg.Cookies.Route = "cas-marker", "smtp-marker", "route-marker"
	cfg.PrintConfig()
	log.Close()
	for _, path := range []string{debug, filepath.Join("log_files", "app.log")} {
		b, err := os.ReadFile(path)
		requireOK(t, err)
		if len(b) == 0 || bytes.Contains(b, []byte("-marker")) {
			t.Fatal("日志缺失或包含敏感信息")
		}
		if path == debug && (!strings.Contains(string(b), "GET") || !strings.Contains(string(b), "POST")) {
			t.Fatal("缺少请求元数据")
		}
		fi, err := os.Stat(path)
		requireOK(t, err)
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0600 {
			t.Fatal("日志权限错误")
		}
	}
}

func TestSaveCookiesExcludesEnvironment(t *testing.T) {
	isolated(t)
	keyring.MockInit()
	disk, err := config.LoadConfig()
	requireOK(t, err)
	requireOK(t, config.SaveConfig(disk))
	for _, name := range []string{"CH_CAS_PASSWORD", "CH_NEWJW_PASSWORD", "CH_SMTP_PASSWORD"} {
		t.Setenv(name, "only-in-memory")
	}
	run, err := config.InitCfg()
	requireOK(t, err)
	c := NewClient(run)
	u, err := url.Parse("https://newjw.hdu.edu.cn/jwglxt")
	requireOK(t, err)
	c.client.Jar.SetCookies(u, []*http.Cookie{{Name: "JSESSIONID", Value: "test-id"}, {Name: "route", Value: "test-route"}})
	requireOK(t, c.SaveCookies(run))
	back, err := config.LoadConfig()
	requireOK(t, err)
	if back.CasLogin.Password != "" || back.NewjwLogin.Password != "" || back.SmtpEmail.Password != "" ||
		back.Cookies.JSESSIONID != "test-id" || back.Cookies.Route != "test-route" {
		t.Fatal("环境变量被回写或会话更新失败")
	}
}
