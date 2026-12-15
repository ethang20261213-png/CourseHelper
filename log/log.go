// Package log 安全版在解析开关后才打开日志文件。
package log

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ethang20261213-png/CourseHelper/internal/privatefs"
	"github.com/fatih/color"
)

var (
	InfoColor = color.New(color.FgGreen).SprintFunc()
	ErrorColor = color.New(color.FgRed).SprintFunc()
	ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")
	console = log.New(os.Stdout, "", log.LstdFlags)
	app = log.New(io.Discard, "", log.LstdFlags)
	debug = log.New(io.Discard, "", log.LstdFlags)
	mu sync.Mutex
	files []*os.File
)

func Init(enabled bool) error {
	mu.Lock()
	defer mu.Unlock()
	if len(files) != 0 {
		return errors.New("日志已初始化")
	}
	const dir = "log_files"
	if err := privatefs.Directory(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, "debug.log")
	if err := privatefs.Tighten(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := privatefs.Append(filepath.Join(dir, "app.log"))
	if err != nil {
		return err
	}
	if enabled {
		d, err := privatefs.Append(path)
		if err != nil {
			f.Close()
			return err
		}
		fmt.Fprintln(os.Stderr, "【隐私提醒】调试日志已启用，包含运行元数据，请勿公开分享。")
		debug.SetOutput(d)
		files = append(files, d)
	}
	app.SetOutput(f)
	files = append(files, f)
	return nil
}

func DebugEnabled() bool { return debug.Writer() != io.Discard }

func Close() {
	mu.Lock()
	defer mu.Unlock()
	app.SetOutput(io.Discard)
	debug.SetOutput(io.Discard)
	for _, f := range files {
		f.Close()
	}
	files = nil
}

func write(prefix string, args ...any) {
	clean := make([]any, len(args))
	for i, arg := range args {
		switch v := arg.(type) {
		case error:
			var u *url.Error
			if errors.As(v, &u) {
				clean[i] = "网络请求失败（地址已省略）"
			} else {
				clean[i] = v.Error()
			}
		case string:
			clean[i] = v
		case int, int64, uint, bool, time.Time, time.Duration:
			clean[i] = v
		default:
			clean[i] = "[已省略]"
		}
	}
	line := ansi.ReplaceAllString(fmt.Sprintln(clean...), "")
	line = strings.NewReplacer("\r", "\\r", "\n", "\\n").Replace(strings.TrimSuffix(line, "\n"))
	console.Println(prefix, line)
	app.Println(prefix, line)
}

func Info(v ...any) { write("[信息]", v...) }
func Error(v ...any) { write("[错误]", v...) }

// Request 仅接受固定字段，不接收 URL、请求值或响应内容。
func Request(method string, status, size, headers, fields int) {
	if method != "GET" && method != "POST" {
		return
	}
	debug.Println(method, "状态", status, "响应字节数", size, "请求头数量", headers, "表单字段数", fields)
}
