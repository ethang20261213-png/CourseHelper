//go:build windows && windows_smoke

package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/zalando/go-keyring"
	"golang.org/x/sys/windows"
)

const localURL = "http://127.0.0.1:6688"

// 托管机父进程可能没有控制台标准句柄。在 ConPTY 内打开真实控制台设备，
// 把它们传给未经修改的 exe，并以 CP936 起始，覆盖传统中文控制台。
func TestConsoleHost(t *testing.T) {
	if os.Getenv("CH_CONPTY_HOST") != "1" {
		t.Skip("仅由 ConPTY 启动")
	}
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		os.Exit(11)
	}
	defer in.Close()
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		os.Exit(12)
	}
	defer out.Close()
	if windows.SetConsoleCP(936) != nil || windows.SetConsoleOutputCP(936) != nil {
		os.Exit(13)
	}
	cmd := exec.Command(os.Getenv("CH_SMOKE_EXE"))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, out
	if cmd.Start() != nil {
		os.Exit(14)
	}
	if os.WriteFile("child.pid", []byte(strconv.Itoa(cmd.Process.Pid)), 0600) != nil {
		cmd.Process.Kill()
		os.Exit(15)
	}
	if cmd.Wait() != nil {
		os.Exit(16)
	}
}

// 持续排空输出，避免 ClosePseudoConsole 等待管道而死锁。终端内容不得写入 CI 日志。
func startConsole(t *testing.T) (*os.File, uint32, string) {
	in, keyboard, err := os.Pipe()
	must(t, err)
	defer in.Close()
	t.Cleanup(func() { keyboard.Close() })
	screen, out, err := os.Pipe()
	must(t, err)
	defer out.Close()
	t.Cleanup(func() { screen.Close() })
	var h windows.Handle
	must(t, windows.CreatePseudoConsole(windows.Coord{X: 220, Y: 50}, windows.Handle(in.Fd()), windows.Handle(out.Fd()), 0, &h))
	t.Cleanup(func() { windows.ClosePseudoConsole(h) })
	ready := make(chan string, 1)
	var size atomic.Int64
	var banner, address, token, redirected, chinese atomic.Bool
	go func() {
		link := regexp.MustCompile(`http://127\.0\.0\.1:6688/\?token=[A-Za-z0-9_-]{43}`)
		// ConPTY 输出为 VT 流，光标移动和颜色指令可能穿插在可见文本中。
		vt := regexp.MustCompile(`\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\))`)
		var data bytes.Buffer
		answered := false
		buf := make([]byte, 4096)
		for {
			n, err := screen.Read(buf)
			if err != nil {
				return
			}
			data.Write(buf[:n])
			raw := data.String()
			if !answered && strings.Contains(raw, "\x1b[6n") {
				// 响应终端的光标位置查询。
				keyboard.WriteString("\x1b[1;1R")
				answered = true
			}
			visible := strings.Join(strings.Fields(vt.ReplaceAllString(raw, "")), "")
			size.Store(int64(len(raw)))
			banner.Store(strings.Contains(visible, "CourseHelper"))
			address.Store(strings.Contains(visible, localURL))
			token.Store(strings.Contains(visible, "?token="))
			redirected.Store(strings.Contains(visible, "标准输出已重定向"))
			chinese.Store(strings.Contains(visible, "本地安全选课助手"))
			if u := link.FindString(visible); u != "" && chinese.Load() {
				ready <- u
				io.Copy(io.Discard, screen)
				return
			}
		}
	}()
	attrs, err := windows.NewProcThreadAttributeList(1)
	must(t, err)
	defer attrs.Delete()
	// Win32 要求传 HPCON 本身，而非它的地址。
	must(t, attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, *(*unsafe.Pointer)(unsafe.Pointer(&h)), unsafe.Sizeof(h)))
	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	si.ProcThreadAttributeList = attrs.List()
	var pi windows.ProcessInformation
	host, err := os.Executable()
	must(t, err)
	t.Setenv("CH_CONPTY_HOST", "1")
	path, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{host, "-test.run=^TestConsoleHost$"}))
	must(t, err)
	must(t, windows.CreateProcess(nil, path, nil, nil, false, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, nil, nil, &si.StartupInfo, &pi))
	windows.CloseHandle(pi.Thread)
	t.Cleanup(func() {
		defer windows.CloseHandle(pi.Process)
		windows.TerminateProcess(pi.Process, 1)
		if state, err := windows.WaitForSingleObject(pi.Process, 5000); err != nil || state != windows.WAIT_OBJECT_0 {
			t.Error("进程未退出")
		}
	})
	select {
	case u := <-ready:
		raw, err := os.ReadFile("child.pid")
		must(t, err)
		pid, err := strconv.ParseUint(string(raw), 10, 32)
		must(t, err)
		return keyboard, uint32(pid), u
	case <-time.After(15 * time.Second):
		var exit uint32
		windows.GetExitCodeProcess(pi.Process, &exit)
		t.Fatalf("ConPTY 超时: bytes=%d banner=%t Chinese=%t address=%t tokenPrefix=%t redirected=%t exit=%d", size.Load(), banner.Load(), chinese.Load(), address.Load(), token.Load(), redirected.Load(), exit)
	}
	return nil, 0, ""
}

func listeners(t *testing.T, pid uint32) []string {
	data, err := exec.Command("netstat.exe", "-ano").Output()
	must(t, err)
	var addrs []string
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 5 && f[0] == "TCP" && f[3] == "LISTENING" && (f[4] == strconv.Itoa(int(pid)) || strings.HasSuffix(f[1], ":6688")) {
			if f[4] != strconv.Itoa(int(pid)) {
				t.Fatal("端口由其他进程占用")
			}
			addrs = append(addrs, f[1])
		}
	}
	return addrs
}

func checkDisk(t *testing.T, want []string) string {
	// 在 LoadConfig 收紧权限之前独立检查 Windows ACL。
	sd, err := windows.GetNamedSecurityInfo(configPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	must(t, err)
	control, _, err := sd.Control()
	must(t, err)
	acl, _, err := sd.DACL()
	must(t, err)
	if control&windows.SE_DACL_PROTECTED == 0 || acl == nil || acl.AceCount != 1 {
		t.Fatal("要求受保护且仅含一条 ACE 的 DACL")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	must(t, windows.GetAce(acl, 0, &ace))
	if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 || ace.Mask != 0x1f01ff {
		t.Fatal("要求显式允许、无继承且完全控制")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	must(t, err)
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if !sid.IsValid() || !sid.Equals(user.User.Sid) {
		t.Fatal("授权主体不是当前用户")
	}
	raw, err := os.ReadFile(configPath)
	must(t, err)
	var disk Config
	must(t, json.Unmarshal(raw, &disk))
	if bytes.Contains(raw, []byte("SYNTH_")) {
		t.Fatal("配置出现明文")
	}
	src := ""
	for _, f := range disk.fields() {
		s, _, err := parseSecret(*f.value)
		if err != nil || s == "" || (src != "" && s != src) {
			t.Fatal("密文格式或密钥来源异常")
		}
		src = s
	}
	cfg, err := LoadConfig()
	must(t, err)
	for i, f := range cfg.fields() {
		if *f.value != want[i] {
			t.Fatal("凭据解密不匹配")
		}
	}
	return src
}

func TestWindowsSmoke(t *testing.T) {
	exe := os.Getenv("CH_SMOKE_EXE")
	if !filepath.IsAbs(exe) || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Fatal("仅在 Windows CI 的独立进程中运行")
	}
	old, err := os.Getwd()
	must(t, err)
	must(t, os.Chdir(t.TempDir()))
	t.Cleanup(func() { must(t, os.Chdir(old)) })
	t.Setenv("APPDATA", t.TempDir())
	for _, name := range []string{"CH_CAS_PASSWORD", "CH_NEWJW_PASSWORD", "CH_SMTP_PASSWORD", "CH_DEBUG", "NO_PROXY"} {
		t.Setenv(name, "")
	}
	// 仅接受后立即断开，绝不读取或转发请求。
	reject, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer reject.Close()
	blocked := make(chan struct{}, 1)
	go func() {
		for {
			c, err := reject.Accept()
			if err != nil {
				return
			}
			c.Close()
			select {
			case blocked <- struct{}{}:
			default:
			}
		}
	}()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY"} {
		t.Setenv(name, "http://"+reject.Addr().String())
	}
	markers := []string{"SYNTH_CAS_PASS_001", "SYNTH_JW_PASS_002", "SYNTH_SMTP_PASS_003", "SYNTH_JSESS_004", "SYNTH_ROUTE_005"}
	// 仅删除本次新建的临时配置所引用、能解密测试标记的随机槽。
	t.Cleanup(func() {
		raw, err := os.ReadFile(configPath)
		if os.IsNotExist(err) {
			return
		}
		must(t, err)
		var disk Config
		must(t, json.Unmarshal(raw, &disk))
		src, payload, err := parseSecret(disk.CasLogin.Password)
		must(t, err)
		id, ok := strings.CutPrefix(src, "v2:kr:")
		if !ok {
			return
		}
		k, err := systemKeys.read(src)
		must(t, err)
		v, err := (&secretKey{source: src, key: k}).open(payload, "cas_login.password")
		if err != nil || v != markers[0] {
			t.Fatal("无法确认测试槽归属")
		}
		must(t, keyring.Delete(service, id))
		if _, err := keyring.Get(service, id); !errors.Is(err, keyring.ErrNotFound) {
			t.Fatal("测试槽未删除")
		}
		t.Log("Credential Manager: test slot removed and verified")
	})
	keyboard, pid, link := startConsole(t)
	if strings.Join(listeners(t, pid), ",") != "127.0.0.1:6688" {
		t.Fatal("监听地址异常")
	}
	t.Log("ConPTY: CP936 -> UTF-8 banner + token; only 127.0.0.1:6688")
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var cookie *http.Cookie
	request := func(path string, body []byte, code int) ([]byte, []*http.Cookie) {
		method := "GET"
		if body != nil {
			method = "POST"
		}
		r, err := http.NewRequest(method, localURL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("请求构造失败")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if body != nil {
			r.Header.Set("Origin", localURL)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Requested-With", "CourseHelper")
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal("本地请求失败")
		}
		defer res.Body.Close()
		if res.StatusCode != code {
			t.Fatalf("HTTP %s %s: got %d want %d", method, r.URL.Path, res.StatusCode, code)
		}
		b, err := io.ReadAll(res.Body)
		must(t, err)
		return b, res.Cookies()
	}
	for _, path := range []string{"/", "/getConfig", "/saveConfig"} {
		request(path, nil, 401)
	}
	_, cookies := request(strings.TrimPrefix(link, localURL), nil, 303)
	if len(cookies) != 1 || !strings.HasPrefix(cookies[0].Name, "ch_") || cookies[0].Value == "" {
		t.Fatal("缺少会话")
	}
	cookie = cookies[0]
	for _, path := range []string{"/", "/main.js", "/main.css"} {
		request(path, nil, 200)
	}
	t.Log("HTTP: 401 x3, 303 + ch_ cookie, 200 x3")
	var form map[string]any
	data, _ := request("/getConfig", nil, 200)
	must(t, json.Unmarshal(data, &form))
	delete(form, "secret_status")
	fields := Config{
		CasLogin:   CasLogin{Username: "demo-cas", Level: "0", DingDingQrLoginEnabled: "0"},
		NewjwLogin: NewjwLogin{Username: "demo-jw", Level: "1"},
		SmtpEmail:  SmtpEmail{Username: "demo-mail", Host: "mail.invalid", Enabled: "0", Port: 465},
		Cookies:    Cookies{Enabled: "0"},
	}
	for i, f := range fields.fields() {
		*f.value = markers[i]
	}
	form["cas_login"], form["newjw_login"], form["smtp_email"], form["cookies"] = fields.CasLogin, fields.NewjwLogin, fields.SmtpEmail, fields.Cookies
	form["course"] = [][]string{{"(2024-2025-1)-DEMO0001-01", "1"}}
	var source string
	for n := 0; n < 2; n++ {
		form["user_agent"] = "demo-" + strconv.Itoa(n)
		b, err := json.Marshal(form)
		must(t, err)
		request("/saveConfig", b, 200)
		src := checkDisk(t, markers)
		if n == 0 {
			source = src
			if src == "v2:file" {
				if _, err := keyring.Get(service, "smoke-session-check"); !errors.Is(err, syscall.Errno(1312)) {
					t.Fatal("文件降级未确认 ERROR_NO_SUCH_LOGON_SESSION")
				}
				t.Log("enc:v2:file: ERROR_NO_SUCH_LOGON_SESSION (1312)")
			} else {
				t.Log("enc:v2:kr: Windows Credential Manager readback OK")
			}
		} else if src != source {
			t.Fatal("留空保存改变了密钥来源")
		}
		data, _ = request("/getConfig", nil, 200)
		if bytes.Contains(data, []byte("SYNTH_")) || bytes.Contains(data, []byte("enc:v2:")) {
			t.Fatal("配置回显泄漏")
		}
		form = nil
		must(t, json.Unmarshal(data, &form))
		status, ok := form["secret_status"].(map[string]any)
		if !ok || len(status) != 4 || form["user_agent"] != "demo-"+strconv.Itoa(n) {
			t.Fatal("状态或非敏感字段不符")
		}
		for _, v := range status {
			if v != true {
				t.Fatal("凭据未保留")
			}
		}
		delete(form, "secret_status")
		for _, f := range fields.fields() {
			group, key, _ := strings.Cut(f.name, ".")
			if form[group].(map[string]any)[key] != "" {
				t.Fatal("敏感字段非空")
			}
		}
		t.Logf("save %d: 200; protected DACL; encrypted + decrypted 5/5; no echo", n+1)
	}
	start := time.Now()
	_, err = keyboard.WriteString("\r")
	must(t, err)
	for len(listeners(t, pid)) > 0 {
		if time.Since(start) > 2*time.Second {
			t.Fatal("端口未关闭")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Windows 拒绝连接也可能延迟数秒，直接重新绑定验证端口可用。
	l, err := net.Listen("tcp4", "127.0.0.1:6688")
	must(t, err)
	l.Close()
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatal("关停超时")
	}
	t.Logf("6688 closed + rebound: %v", elapsed)
	select {
	case <-blocked:
	case <-time.After(8 * time.Second):
		t.Fatal("代理未拦截登录")
	}
	checkLog := func() bool {
		b, err := os.ReadFile(filepath.Join("log_files", "app.log"))
		must(t, err)
		for _, v := range []string{"SYNTH_", "?token=", cookie.Value, "demo-cas", "demo-jw", "demo-mail"} {
			if bytes.Contains(b, []byte(v)) {
				t.Fatal("日志泄漏")
			}
		}
		if _, err := os.Stat(filepath.Join("log_files", "debug.log")); !os.IsNotExist(err) {
			t.Fatal("存在调试日志")
		}
		return bytes.Contains(b, []byte("读取配置文件成功")) && bytes.Contains(b, []byte("网络请求失败")) && bytes.Contains(b, []byte("登录失败..."))
	}
	for !checkLog() {
		if time.Since(start) > 12*time.Second {
			t.Fatal("未确认解密与离线登录失败")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Log("config loaded; loopback proxy blocked login; clean log; no debug")
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe)
	cmd.Stdin = strings.NewReader("\n")
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	must(t, cmd.Run())
	if strings.Contains(out.String()+stderr.String(), "?token=") || !strings.Contains(stderr.String(), "标准输出已重定向，不输出一次性链接") || !checkLog() {
		t.Fatal("重定向或日志不符合要求")
	}
	t.Log("non-TTY: token hidden; Chinese stderr OK")
}
