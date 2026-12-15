package web

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strings"

	"github.com/ethang20261213-png/CourseHelper/config"
	"github.com/iancoleman/orderedmap"
)

type WebConfig struct {
	CasLogin config.CasLogin `json:"cas_login"`
	NewjwLogin config.NewjwLogin `json:"newjw_login"`
	UserAgent string `json:"user_agent"`
	Cookies config.Cookies `json:"cookies"`
	Time config.Time `json:"time"`
	Course [][]string `json:"course"`
	WaitCourse config.WaitCourse `json:"wait_course"`
	SmtpEmail config.SmtpEmail `json:"smtp_email"`
	StartTime string `json:"start_time"`
}

type SecretStatus struct {
	CAS bool `json:"cas_password_set"`
	NewJW bool `json:"newjw_password_set"`
	SMTP bool `json:"smtp_password_set"`
	Cookies bool `json:"cookies_set"`
}

type response struct {
	WebConfig
	Status SecretStatus `json:"secret_status"`
}

type update struct {
	WebConfig
	Clear bool `json:"clear_cookies"`
}

func view(c *config.Config) response {
	r := c.Runtime()
	out := response{
		WebConfig: WebConfig{
			CasLogin: c.CasLogin, NewjwLogin: c.NewjwLogin, UserAgent: c.UserAgent,
			Time: c.Time, WaitCourse: c.WaitCourse, SmtpEmail: c.SmtpEmail, StartTime: c.StartTime,
			Cookies: config.Cookies{Enabled: c.Cookies.Enabled},
		},
		Status: SecretStatus{
			CAS: r.CasLogin.Password != "", NewJW: r.NewjwLogin.Password != "",
			SMTP: r.SmtpEmail.Password != "", Cookies: c.Cookies.JSESSIONID != "" && c.Cookies.Route != "",
		},
	}
	out.CasLogin.Password, out.NewjwLogin.Password, out.SmtpEmail.Password = "", "", ""
	if out.SmtpEmail.Port <= 0 {
		out.SmtpEmail.Port = 465
	}
	if c.Course != nil {
		for _, k := range c.Course.Keys() {
			v, _ := c.Course.Get(k)
			if value, ok := v.(string); ok {
				out.Course = append(out.Course, []string{k, value})
			}
		}
	}
	return out
}

func (a *app) get(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "方法不允许", http.StatusMethodNotAllowed)
		return
	}
	a.files.Lock()
	c, err := config.LoadConfig()
	a.files.Unlock()
	if err != nil {
		http.Error(w, "读取失败，请检查配置、密钥及文件权限", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(view(c))
}

func merge(c *config.Config, u update) error {
	if len(u.Course) == 0 {
		return errors.New("缺少课程列表")
	}
	courses := orderedmap.New()
	for _, row := range u.Course {
		if len(row) != 2 || (row[1] != "0" && row[1] != "1") {
			return errors.New("课程格式错误")
		}
		if _, exists := courses.Get(row[0]); exists {
			return errors.New("存在重复课程")
		}
		courses.Set(row[0], row[1])
	}
	u.CasLogin.Username = strings.TrimSpace(u.CasLogin.Username)
	u.NewjwLogin.Username = strings.TrimSpace(u.NewjwLogin.Username)
	u.SmtpEmail.Host = strings.TrimSpace(u.SmtpEmail.Host)
	u.SmtpEmail.Username = strings.TrimSpace(u.SmtpEmail.Username)
	casChanged := c.CasLogin.Username != u.CasLogin.Username
	jwChanged := c.NewjwLogin.Username != u.NewjwLogin.Username
	smtpChanged := c.SmtpEmail.Host != u.SmtpEmail.Host || c.SmtpEmail.Username != u.SmtpEmail.Username
	for _, item := range []struct {
		env, old string
		next *string
		changed bool
	}{
		{"CH_CAS_PASSWORD", c.CasLogin.Password, &u.CasLogin.Password, casChanged},
		{"CH_NEWJW_PASSWORD", c.NewjwLogin.Password, &u.NewjwLogin.Password, jwChanged},
		{"CH_SMTP_PASSWORD", c.SmtpEmail.Password, &u.SmtpEmail.Password, smtpChanged},
	} {
		if os.Getenv(item.env) != "" && (*item.next != "" || (item.changed && item.env == "CH_SMTP_PASSWORD")) {
			return errors.New("该密码由环境变量托管，请先在终端核对并解除对应覆盖")
		}
		if *item.next == "" {
			if item.changed && item.old != "" {
				return errors.New("账号或邮件服务器变化，请重新填写对应凭据")
			}
			*item.next = item.old
		}
	}
	if u.Clear && (u.Cookies.JSESSIONID != "" || u.Cookies.Route != "") {
		return errors.New("清除和更新 Cookie 不能同时操作")
	}
	if !u.Clear && !casChanged && !jwChanged {
		if u.Cookies.JSESSIONID == "" {
			u.Cookies.JSESSIONID = c.Cookies.JSESSIONID
		}
		if u.Cookies.Route == "" {
			u.Cookies.Route = c.Cookies.Route
		}
	}
	c.CasLogin, c.NewjwLogin, c.SmtpEmail = u.CasLogin, u.NewjwLogin, u.SmtpEmail
	c.Cookies, c.Course, c.WaitCourse = u.Cookies, courses, u.WaitCourse
	c.Time, c.StartTime, c.UserAgent = u.Time, u.StartTime, u.UserAgent
	if err := c.Runtime().Validate(); err != nil {
		return errors.New("配置无效，请核对登录方式、学年学期、课程、时间和邮件设置")
	}
	return nil
}

func (a *app) save(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "方法不允许", http.StatusMethodNotAllowed)
		return
	}
	if !csrfOK(r) {
		http.Error(w, "来源校验失败", http.StatusForbidden)
		return
	}
	if typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || typ != "application/json" {
		http.Error(w, "仅支持 JSON", http.StatusUnsupportedMediaType)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var u update
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(&u)
	if err == nil {
		err = dec.Decode(new(any))
		switch err {
		case nil:
			err = errors.New("多余数据")
		case io.EOF:
			err = nil
		}
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "请求过大", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "请求格式错误", http.StatusBadRequest)
		}
		return
	}
	a.gate.Lock()
	if a.closing {
		a.gate.Unlock()
		http.Error(w, "服务正在关闭", http.StatusServiceUnavailable)
		return
	}
	a.active.Add(1)
	a.gate.Unlock()
	defer a.active.Done()
	a.files.Lock()
	defer a.files.Unlock()
	c, err := config.LoadConfig()
	if err != nil {
		http.Error(w, "无法读取原配置，已停止保存", http.StatusInternalServerError)
		return
	}
	if err := merge(c, u); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := config.SaveConfig(c); err != nil {
		if errors.Is(err, config.ErrKeyLocation) {
			http.Error(w, "密钥目录与程序目录或工作目录冲突，请将程序移至独立目录并在该目录中启动后重试", http.StatusInternalServerError)
			return
		}
		http.Error(w, "保存失败，请检查密钥、文件权限及配置是否已变化", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}
