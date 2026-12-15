package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

var errCipher = errors.New("凭据格式未知、密钥不匹配或密文损坏，已停止读取")

type field struct {
	name string
	value *string
}

func (c *Config) fields() []field {
	return []field{
		{"cas_login.password", &c.CasLogin.Password},
		{"newjw_login.password", &c.NewjwLogin.Password},
		{"smtp_email.password", &c.SmtpEmail.Password},
		{"cookies.JSESSIONID", &c.Cookies.JSESSIONID},
		{"cookies.route", &c.Cookies.Route},
	}
}

func parseSecret(v string) (source, payload string, err error) {
	switch {
	case !strings.HasPrefix(v, "enc:"):
		return "", v, nil
	case strings.HasPrefix(v, "enc:v2:file:"):
		return "v2:file", strings.TrimPrefix(v, "enc:v2:file:"), nil
	case strings.HasPrefix(v, "enc:v2:kr:"):
		id, data, ok := strings.Cut(strings.TrimPrefix(v, "enc:v2:kr:"), ":")
		if ok {
			return "v2:kr:" + id, data, nil
		}
	}
	return "", "", errCipher
}

func (k *secretKey) gcm() (cipher.AEAD, error) {
	if len(k.key) != 32 {
		return nil, errKey
	}
	block, err := aes.NewCipher(k.key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (k *secretKey) seal(plain, name string) (string, error) {
	aead, err := k.gcm()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	data := aead.Seal(nonce, nonce, []byte(plain), []byte(name))
	return "enc:" + k.source + ":" + base64.StdEncoding.EncodeToString(data), nil
}

func (k *secretKey) open(payload, name string) (string, error) {
	aead, err := k.gcm()
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(payload)
	n := aead.NonceSize()
	if err != nil || len(raw) < n+aead.Overhead() {
		return "", errCipher
	}
	plain, err := aead.Open(nil, raw[:n], raw[n:], []byte(name))
	if err != nil {
		return "", errCipher
	}
	return string(plain), nil
}

// 迁移判定只检查原始磁盘值，不能检查已解密或已覆盖的运行值。
func (c *Config) needsMigration() bool {
	for _, f := range c.fields() {
		v := *f.value
		if v != "" && !strings.HasPrefix(v, "enc:") {
			return true
		}
	}
	return false
}

func (c *Config) decrypt(s *keyStore) (bool, error) {
	migrate := c.needsMigration()
	keys := make(map[string]*secretKey)
	for _, f := range c.fields() {
		if *f.value == "" {
			continue
		}
		src, data, err := parseSecret(*f.value)
		if err != nil {
			return false, err
		}
		if src == "" {
			continue
		}
		k := keys[src]
		if k == nil {
			b, err := s.read(src)
			if err != nil {
				return false, err
			}
			k = &secretKey{src, b}
			keys[src] = k
		}
		plain, err := k.open(data, f.name)
		if err != nil {
			return false, err
		}
		*f.value = plain
		if c.key == nil || strings.HasPrefix(src, "v2:kr:") {
			c.key = k
		}
	}
	return migrate, nil
}

func (c *Config) encrypt(s *keyStore) error {
	for _, f := range c.fields() {
		if *f.value == "" {
			continue
		}
		if c.key == nil {
			key, err := s.create()
			if err != nil {
				return err
			}
			c.key = key
		}
		sealed, err := c.key.seal(*f.value, f.name)
		if err != nil {
			return err
		}
		*f.value = sealed
	}
	return nil
}
