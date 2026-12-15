package util

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestSMTPPolicy(t *testing.T) {
	for _, port := range []int{-1, 0, 465, 587} {
		p, err := smtpPort(port)
		if err != nil || (port <= 0 && p != 465) || (port > 0 && port != p) {
			t.Fatal("端口选择错误")
		}
	}
	for _, p := range []int{25, 80, 2525, 65536} {
		if _, err := smtpPort(p); err == nil {
			t.Fatal("接受了未授权端口")
		}
	}
	cfg := smtpTLS("example.com", nil)
	if cfg.MinVersion != tls.VersionTLS12 || cfg.ServerName != "example.com" {
		t.Fatal("TLS 配置不符合要求")
	}
}

type observed struct {
	auth, mail bool
}

// 本地模拟服务器只记录命令类别，不保留任何凭据或邮件内容。
func simulate(conn net.Conn, cfg *tls.Config, port int, advertise bool) (seen observed) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5*time.Second))
	upgrade := func() bool {
		c := tls.Server(conn, cfg)
		if c.Handshake() != nil {
			return false
		}
		conn = c
		return true
	}
	if port == 465 && !upgrade() {
		return
	}
	fmt.Fprint(conn, "220 localhost ESMTP\r\n")
	scanner := bufio.NewReader(conn)
	for {
		line, err := scanner.ReadString('\n')
		if err != nil {
			return
		}
		switch {
		case strings.HasPrefix(line, "EHLO"):
			io.WriteString(conn, "250-localhost\r\n")
			if port == 587 && advertise {
				io.WriteString(conn, "250-STARTTLS\r\n")
			}
			io.WriteString(conn, "250 AUTH PLAIN\r\n")
		case strings.HasPrefix(line, "STARTTLS"):
			io.WriteString(conn, "220 Ready\r\n")
			if !upgrade() {
				return
			}
			scanner = bufio.NewReader(conn)
		case strings.HasPrefix(line, "AUTH "):
			seen.auth = true
			io.WriteString(conn, "235 OK\r\n")
		case strings.HasPrefix(line, "MAIL "), strings.HasPrefix(line, "RCPT "):
			seen.mail = true
			io.WriteString(conn, "250 OK\r\n")
		case strings.HasPrefix(line, "DATA"):
			io.WriteString(conn, "354 Continue\r\n")
			for {
				row, err := scanner.ReadString('\n')
				if err != nil {
					return
				}
				if row == ".\r\n" {
					break
				}
			}
			io.WriteString(conn, "250 OK\r\n")
		case strings.HasPrefix(line, "QUIT"):
			io.WriteString(conn, "221 OK\r\n")
			return
		default:
			io.WriteString(conn, "500 Unsupported\r\n")
		}
	}
}

func TestSMTPTLSBeforeAuthentication(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	for _, tc := range []struct {
		name, host string
		port int
		advertise, trust, legacy, success bool
	}{
		{"implicit", "127.0.0.1", 465, false, true, false, true},
		{"explicit", "127.0.0.1", 587, true, true, false, true},
		{"missing", "127.0.0.1", 587, false, true, false, false},
		{"wrong-host", "wrong.invalid", 587, true, true, false, false},
		{"untrusted", "127.0.0.1", 465, false, false, false, false},
		{"old-tls", "127.0.0.1", 587, true, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tls.Config{Certificates: fixture.TLS.Certificates}
			if tc.legacy {
				cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS11, tls.VersionTLS11
			}
			pool := roots
			if !tc.trust {
				pool = x509.NewCertPool()
			}
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			done := make(chan observed, 1)
			go func() {
				conn, err := l.Accept()
				if err != nil {
					done <- observed{}
					return
				}
				done <- simulate(conn, cfg, tc.port, tc.advertise)
			}()
			conn, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			conn.SetDeadline(time.Now().Add(5*time.Second))
			addr := &mail.Address{Address: "offline@example.invalid"}
			err = deliver(conn, tc.host, tc.port, pool, addr, addr, "synthetic", "本地测试", "正文")
			conn.Close()
			got := <-done
			if (err == nil) != tc.success || got.auth != tc.success || got.mail != tc.success {
				t.Fatalf("加密策略错误，认证=%t 发信=%t 错误=%v", got.auth, got.mail, err)
			}
		})
	}
}
