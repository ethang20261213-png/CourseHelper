package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
)

type auth struct {
	mu sync.Mutex
	login, session, name string
}

func newAuth() (*auth, error) {
	b := make([]byte, 80)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	encode := base64.RawURLEncoding.EncodeToString
	return &auth{login: encode(b[:32]), session: encode(b[32:64]), name: "ch_" + encode(b[64:])}, nil
}

func (a *auth) redeem(w http.ResponseWriter, token string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.login == "" || subtle.ConstantTimeCompare([]byte(a.login), []byte(token)) != 1 {
		return false
	}
	a.login = ""
	http.SetCookie(w, &http.Cookie{
		Name: a.name, Value: a.session, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	return true
}

func (a *auth) valid(r *http.Request) bool {
	c, err := r.Cookie(a.name)
	return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(a.session)) == 1
}

func csrfOK(r *http.Request) bool {
	values := r.Header.Values("X-Requested-With")
	if len(values) != 1 || values[0] != "CourseHelper" {
		return false
	}
	if v := r.Header.Values("Sec-Fetch-Site"); v != nil && (len(v) != 1 || v[0] != "same-origin") {
		return false
	}
	// Host 已经通过白名单。只接受完整的序列化来源，不容许额外路径或用户信息。
	if v := r.Header.Values("Origin"); v != nil && (len(v) != 1 || !strings.EqualFold(v[0], "http://"+r.Host)) {
		return false
	}
	return true
}
