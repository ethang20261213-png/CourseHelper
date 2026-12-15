package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethang20261213-png/CourseHelper/config"
	"github.com/zalando/go-keyring"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) (*http.Server, string) {
	t.Helper()
	old, err := os.Getwd()
	check(t, err)
	check(t, os.Chdir(t.TempDir()))
	t.Cleanup(func() { check(t, os.Chdir(old)) })
	keyring.MockInit()
	for _, name := range []string{"CH_CAS_PASSWORD", "CH_NEWJW_PASSWORD", "CH_SMTP_PASSWORD"} {
		t.Setenv(name, "")
	}
	l, err := listen(0, 1)
	check(t, err)
	var out bytes.Buffer
	srv, err := start(l, &out)
	check(t, err)
	t.Cleanup(func() { srv.Close() })
	u, err := url.Parse(strings.Fields(out.String())[1])
	check(t, err)
	if u.Hostname() != "127.0.0.1" || u.Host != srv.Addr {
		t.Fatal("非回环监听")
	}
	return srv, u.RequestURI()
}

func request(srv *http.Server, method, path string, cookie *http.Cookie, data []byte, tweak func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(data))
	r.Host = srv.Addr
	if cookie != nil {
		r.AddCookie(cookie)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Requested-With", "CourseHelper")
	r.Header.Set("Origin", "http://"+r.Host)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if tweak != nil {
		tweak(r)
	}
	w := httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, r)
	return w
}

func redeem(t *testing.T, srv *http.Server, link string) *http.Cookie {
	t.Helper()
	w := request(srv, "GET", link, nil, nil, nil)
	cookies := w.Result().Cookies()
	if w.Code != 303 || w.Header().Get("Location") != "/" || len(cookies) != 1 {
		t.Fatal("首次兑换失败")
	}
	c := cookies[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.MaxAge != 0 ||
		c.Path != "/" || !c.Expires.IsZero() || strings.Contains(link, c.Value) {
		t.Fatal("会话隔离失败")
	}
	return c
}

func TestAuthAndCSRF(t *testing.T) {
	s, link := fixture(t)
	for _, path := range []string{"/", "/getConfig", "/saveConfig", "/main.js", "/main.css"} {
		w := request(s, "GET", path, nil, nil, nil)
		if w.Code != 401 {
			t.Fatal("未授权请求被放行")
		}
		for _, h := range []string{"Cache-Control", "Content-Security-Policy", "Referrer-Policy", "X-Frame-Options", "X-Content-Type-Options"} {
			if w.Header().Get(h) == "" {
				t.Fatal("错误响应缺少安全头", h)
			}
		}
		if request(s, "GET", path, nil, nil, func(r *http.Request) { r.Host = "invalid.test" }).Code != 403 {
			t.Fatal("未拒绝非法主机")
		}
	}
	cookie := redeem(t, s, link)
	for _, path := range []string{link, "/?token=", link + "&token=x"} {
		if request(s, "GET", path, cookie, nil, nil).Code != 401 {
			t.Fatal("重复兑换成功")
		}
	}
	for _, path := range []string{"/", "/main.js", "/main.css"} {
		w := request(s, "GET", path, cookie, nil, nil)
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'; style-src 'self'; connect-src 'self';") {
			t.Fatal("资源加载或 CSP 错误")
		}
	}
	for _, tweak := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("X-Requested-With") },
		func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		func(r *http.Request) { r.Header.Set("Origin", "https://"+r.Host) },
		func(r *http.Request) { r.Header.Set("Origin", "http://invalid.test") },
		func(r *http.Request) { r.Header.Set("Origin", "") },
		func(r *http.Request) { r.Header.Add("Origin", "http://"+r.Host) },
	} {
		if request(s, "POST", "/saveConfig", cookie, nil, tweak).Code != 403 {
			t.Fatal("非法来源未拒绝")
		}
	}
	if request(s, "GET", "/saveConfig", cookie, nil, nil).Code != 405 ||
		request(s, "POST", "/getConfig", cookie, nil, nil).Code != 405 {
		t.Fatal("方法限制失效")
	}
	if request(s, "POST", "/saveConfig", cookie, bytes.Repeat([]byte(" "), (1<<20)+1), nil).Code != 413 {
		t.Fatal("请求体限制失效")
	}
	for _, bad := range []string{"{}{}", `{"secret_status":{}}`, "null"} {
		if request(s, "POST", "/saveConfig", cookie, []byte(bad), nil).Code != 400 {
			t.Fatal("无效 JSON 或只读字段被接受")
		}
	}
}

func TestDirectSaveAndBlankFields(t *testing.T) {
	s, link := fixture(t)
	cookie := redeem(t, s, link)
	c, err := config.LoadConfig()
	check(t, err)
	u := update{WebConfig: view(c).WebConfig}
	u.CasLogin.Password, u.NewjwLogin.Password, u.SmtpEmail.Password = "cas-mark", "jw-mark", "smtp-mark"
	u.Cookies.JSESSIONID, u.Cookies.Route = "id-mark", "route-mark"
	post := func(want int) {
		b, err := json.Marshal(u)
		check(t, err)
		if w := request(s, "POST", "/saveConfig", cookie, b, nil); w.Code != want {
			t.Fatal("保存响应异常", w.Code)
		}
	}
	post(200)
	for _, name := range []string{"CH_CAS_PASSWORD", "CH_NEWJW_PASSWORD", "CH_SMTP_PASSWORD"} {
		t.Setenv(name, "runtime-mark")
	}
	w := request(s, "GET", "/getConfig", cookie, nil, nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "-mark") || strings.Contains(w.Body.String(), "enc:v") {
		t.Fatal("配置泄露")
	}
	var got response
	check(t, json.Unmarshal(w.Body.Bytes(), &got))
	if got.Status != (SecretStatus{true, true, true, true}) {
		t.Fatal("凭据状态不正确")
	}
	u = update{WebConfig: got.WebConfig}
	post(200)
	back, err := config.LoadConfig()
	check(t, err)
	if back.CasLogin.Password != "cas-mark" || back.NewjwLogin.Password != "jw-mark" ||
		back.SmtpEmail.Password != "smtp-mark" || back.Cookies.Route != "route-mark" || back.Cookies.JSESSIONID != "id-mark" {
		t.Fatal("未保留磁盘值")
	}
	u.SmtpEmail.Host = "other.invalid"
	post(400)
	u.SmtpEmail.Host = back.SmtpEmail.Host
	u.Clear = true
	post(200)
	back, err = config.LoadConfig()
	check(t, err)
	if back.Cookies.Route != "" || back.Cookies.JSESSIONID != "" {
		t.Fatal("未清空会话")
	}
}

func TestConcurrentRedeemAndShutdown(t *testing.T) {
	s, link := fixture(t)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if request(s, "GET", link, nil, nil, nil).Code == 303 {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatal("并发兑换次数错误")
	}
	_, port, err := net.SplitHostPort(s.Addr)
	check(t, err)
	p, err := net.LookupPort("tcp", port)
	check(t, err)
	if other, err := listen(p, 1); err == nil {
		other.Close()
		t.Fatal("占用端口未正确报错")
	}
	a := s.Handler.(*app)
	a.active.Add(1)
	done := make(chan error, 1)
	go func() { done <- Shutdown(context.Background(), s) }()
	select {
	case <-done:
		t.Fatal("未等待保存结束")
	case <-time.After(30*time.Millisecond):
	}
	a.active.Done()
	check(t, <-done)
	if conn, err := net.DialTimeout("tcp", s.Addr, time.Second); err == nil {
		conn.Close()
		t.Fatal("关停后仍可连接")
	}
}

func TestImmediateShutdown(t *testing.T) {
	s, _ := fixture(t)
	check(t, Shutdown(context.Background(), s))
	if conn, err := net.DialTimeout("tcp", s.Addr, time.Second); err == nil {
		conn.Close()
		t.Fatal("关停竞态")
	}
}

func TestSaveAcrossConcurrentRequests(t *testing.T) {
	s, link := fixture(t)
	cookie := redeem(t, s, link)
	c, err := config.LoadConfig()
	check(t, err)
	first := update{WebConfig: view(c).WebConfig}
	second := first
	first.CasLogin.Password = "one-marker"
	second.NewjwLogin.Password = "two-marker"
	firstBody, err := json.Marshal(first)
	check(t, err)
	secondBody, err := json.Marshal(second)
	check(t, err)
	results := make(chan int, 2)
	for _, b := range [][]byte{firstBody, secondBody} {
		go func(body []byte) {
			results <- request(s, "POST", "/saveConfig", cookie, body, nil).Code
		}(b)
	}
	for i := 0; i < 2; i++ {
		if code := <-results; code != 200 {
			t.Fatal("并发保存失败", code)
		}
	}
	after, err := config.LoadConfig()
	check(t, err)
	if after.CasLogin.Password != "one-marker" || after.NewjwLogin.Password != "two-marker" {
		t.Fatal("并发保存丢失了更新")
	}
}

func TestLiveListenerAndDistinctSession(t *testing.T) {
	s, link := fixture(t)
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Get("http://" + s.Addr + link)
	check(t, err)
	res.Body.Close()
	cookies := res.Cookies()
	if res.StatusCode != 303 || len(cookies) != 1 {
		t.Fatal("真实回环服务兑换失败")
	}
	authn, err := newAuth()
	check(t, err)
	if authn.name == cookies[0].Name || authn.session == cookies[0].Value {
		t.Fatal("不同服务重用了会话")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	check(t, Shutdown(ctx, s))
}

func TestSaveKeyLocationConflict(t *testing.T) {
	s, link := fixture(t)
	cookie := redeem(t, s, link)
	cwd, err := os.Getwd()
	check(t, err)
	home := filepath.Join(cwd, "nested-home")
	for _, name := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(name, home)
	}
	keyring.MockInitWithError(os.ErrPermission)
	t.Cleanup(keyring.MockInit)
	c, err := config.LoadConfig()
	check(t, err)
	u := update{WebConfig: view(c).WebConfig}
	u.CasLogin.Password = "test-marker"
	body, err := json.Marshal(u)
	check(t, err)
	w := request(s, "POST", "/saveConfig", cookie, body, nil)
	const want = "密钥目录与程序目录或工作目录冲突，请将程序移至独立目录并在该目录中启动后重试"
	if w.Code != http.StatusInternalServerError || strings.TrimSpace(w.Body.String()) != want {
		t.Fatal("目录冲突必须只返回无路径的操作提示和 500")
	}
	if _, err := os.Stat("config.json"); !os.IsNotExist(err) {
		t.Fatal("目录冲突时不应写入配置")
	}
}
