// 安全版将配置服务限制在本机和配置阶段。
package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-isatty"
)

//go:embed main.html main.js main.css
var assets embed.FS

type app struct {
	auth *auth
	port string
	mux *http.ServeMux
	files sync.Mutex
	gate sync.Mutex
	closing bool
	active sync.WaitGroup
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if r.Host != "127.0.0.1:"+a.port && !strings.EqualFold(r.Host, "localhost:"+a.port) {
		http.Error(w, "无效主机", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/" && r.Method == http.MethodGet && r.URL.RawQuery != "" {
		raw := r.URL.RawQuery
		if !strings.HasPrefix(raw, "token=") || !a.auth.redeem(w, strings.TrimPrefix(raw, "token=")) {
			http.Error(w, "链接无效或已使用", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if !a.auth.valid(r) {
		http.Error(w, "请使用终端中的一次性链接", http.StatusUnauthorized)
		return
	}
	a.mux.ServeHTTP(w, r)
}

func (a *app) page(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "方法不允许", http.StatusMethodNotAllowed)
		return
	}
	var name, mimeType string
	switch r.URL.Path {
	case "/":
		name, mimeType = "main.html", "text/html"
	case "/main.css":
		name, mimeType = "main.css", "text/css"
	case "/main.js":
		name, mimeType = "main.js", "text/javascript"
	default:
		http.NotFound(w, r)
		return
	}
	data, err := assets.ReadFile(name)
	if err != nil {
		http.Error(w, "页面不可用", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", mimeType+"; charset=utf-8")
	w.Write(data)
}

func listen(first, count int) (net.Listener, error) {
	for i := 0; i < count; i++ {
		l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(first+i)))
		if err == nil {
			return l, nil
		}
	}
	return nil, errors.New("本地配置端口不可用")
}

// 在 Serve 注册监听器后再向调用方返回，避免立即按 Enter 时出现关停竞态。
type readyListener struct {
	net.Listener
	once sync.Once
	ready chan struct{}
}

func (l *readyListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.ready) })
	return l.Listener.Accept()
}

func start(l net.Listener, out io.Writer) (*http.Server, error) {
	authn, err := newAuth()
	if err != nil {
		l.Close()
		return nil, err
	}
	addr := l.Addr().String()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		l.Close()
		return nil, err
	}
	a := &app{auth: authn, port: port, mux: http.NewServeMux()}
	a.mux.HandleFunc("/", a.page)
	a.mux.HandleFunc("/getConfig", a.get)
	a.mux.HandleFunc("/saveConfig", a.save)
	srv := &http.Server{
		Addr: addr, Handler: a, ReadHeaderTimeout: 5*time.Second, ReadTimeout: 10*time.Second,
		WriteTimeout: 20*time.Second, IdleTimeout: 15*time.Second, MaxHeaderBytes: 16<<10,
		ErrorLog: log.New(io.Discard, "", 0), DisableGeneralOptionsHandler: true,
	}
	ready := &readyListener{Listener: l, ready: make(chan struct{})}
	done := make(chan error, 1)
	link := fmt.Sprintf("http://%s/?token=%s", addr, authn.login)
	go func() { done <- srv.Serve(ready) }()
	select {
	case err := <-done:
		return nil, err
	case <-ready.ready:
		if out != nil {
			fmt.Fprintln(out, "一次性配置链接（请勿分享）", link)
		}
		return srv, nil
	}
}

func StartWebServer() (*http.Server, error) {
	l, err := listen(6688, 100)
	if err != nil {
		return nil, err
	}
	var out io.Writer
	if isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd()) {
		out = os.Stdout
	} else {
		fmt.Fprintln(os.Stderr, "标准输出已重定向，不输出一次性链接。可按回车读取已有配置。")
	}
	return start(l, out)
}

// Shutdown 先禁止进入新的保存操作，再关闭端口并等待已经开始的提交。
func Shutdown(ctx context.Context, srv *http.Server) error {
	a := srv.Handler.(*app)
	a.gate.Lock()
	a.closing = true
	a.gate.Unlock()
	err := srv.Shutdown(ctx)
	if err != nil {
		closeErr := srv.Close()
		if errors.Is(err, context.DeadlineExceeded) {
			err = closeErr
		} else {
			err = errors.Join(err, closeErr)
		}
	}
	a.active.Wait()
	return err
}
