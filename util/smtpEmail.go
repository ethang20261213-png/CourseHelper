// 安全版使用标准库，只有通过证书校验的 TLS 连接才能认证。
package util

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

func smtpPort(port int) (int, error) {
	if port <= 0 {
		return 465, nil
	}
	if port != 465 && port != 587 {
		return 0, errors.New("仅支持 465 和 587 端口")
	}
	return port, nil
}

func smtpTLS(host string, roots *x509.CertPool) *tls.Config {
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: roots}
}

func secureSMTP(conn net.Conn, host string, port int, roots *x509.CertPool) (*smtp.Client, error) {
	cfg := smtpTLS(host, roots)
	switch port {
	case 465:
		t := tls.Client(conn, cfg)
		if err := t.Handshake(); err != nil {
			return nil, err
		}
		conn = t
	case 587:
	default:
		return nil, errors.New("不支持的邮件端口")
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return nil, err
	}
	if port == 587 {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			c.Close()
			return nil, errors.New("邮件服务未提供 STARTTLS")
		}
		if err := c.StartTLS(cfg); err != nil {
			c.Close()
			return nil, err
		}
	}
	state, ok := c.TLSConnectionState()
	if !ok || !state.HandshakeComplete || len(state.VerifiedChains) == 0 || state.Version < tls.VersionTLS12 {
		c.Close()
		return nil, errors.New("邮件连接未通过 TLS 校验")
	}
	return c, nil
}

func SendEmail(host string, port int, username, password, to, subject, body string) error {
	port, err := smtpPort(port)
	if err != nil {
		return err
	}
	if host == "" || password == "" || strings.ContainsAny(host+username+to+subject, "\r\n") {
		return errors.New("邮件配置或主题无效")
	}
	from, err := mail.ParseAddress(username)
	if err != nil {
		return errors.New("发件地址格式错误")
	}
	dest, err := mail.ParseAddress(to)
	if err != nil {
		return errors.New("收件地址格式错误")
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 10*time.Second)
	if err != nil {
		return errors.New("连接邮件服务器失败")
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(25*time.Second)); err != nil {
		return errors.New("设置邮件超时失败")
	}
	if err := deliver(conn, host, port, nil, from, dest, password, subject, body); err != nil {
		// 服务器诊断信息可能包含地址或会话值。
		return errors.New("邮件发送失败，请核对 TLS、端口、发件地址及授权码")
	}
	return nil
}

func deliver(conn net.Conn, host string, port int, roots *x509.CertPool, from, to *mail.Address, password, subject, body string) error {
	c, err := secureSMTP(conn, host, port, roots)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Auth(smtp.PlainAuth("", from.Address, password, host)); err != nil {
		return err
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(to.Address); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n",
		from.String(), to.String(), mime.BEncoding.Encode("UTF-8", subject), time.Now().Format(time.RFC1123Z))
	if err != nil {
		return err
	}
	q := quotedprintable.NewWriter(w)
	if _, err := q.Write([]byte(body)); err != nil {
		return err
	}
	if err := q.Close(); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
