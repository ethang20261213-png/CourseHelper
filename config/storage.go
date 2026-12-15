package config

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"

	"github.com/ethang20261213-png/CourseHelper/internal/privatefs"
	"github.com/ethang20261213-png/CourseHelper/log"
)

const configPath = "config.json"

func load(allowDefault bool) (*Config, bool, error) {
	var cfg Config
	err := privatefs.Tighten(configPath)
	var raw []byte
	switch {
	case err == nil:
		raw, err = os.ReadFile(configPath)
		if err != nil {
			return nil, false, err
		}
		cfg.exists = true
		cfg.digest = sha256.Sum256(raw)
	case allowDefault && os.IsNotExist(err):
		raw = []byte(DefaultConfig)
	default:
		return nil, false, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, false, errors.New("配置文件格式错误，已保留原文件")
	}
	migrate, err := cfg.decrypt(systemKeys)
	if err != nil {
		return nil, false, err
	}
	return &cfg, migrate, nil
}

// LoadConfig 只提供持久配置。Web 编辑不得复制环境变量密码。
func LoadConfig() (*Config, error) {
	cfg, _, err := load(true)
	return cfg, err
}

// Runtime 返回只供验证和登录使用的副本，不允许交给 SaveConfig。
func (c *Config) Runtime() *Config {
	r := *c
	r.runtimeOnly = true
	for name, dst := range map[string]*string{
		"CH_CAS_PASSWORD": &r.CasLogin.Password,
		"CH_NEWJW_PASSWORD": &r.NewjwLogin.Password,
		"CH_SMTP_PASSWORD": &r.SmtpEmail.Password,
	} {
		if v := os.Getenv(name); v != "" {
			*dst = v
		}
	}
	return &r
}

func InitCfg() (*Config, error) {
	disk, migrate, err := load(false)
	if err != nil {
		return nil, err
	}
	run := disk.Runtime()
	if err := run.Validate(); err != nil {
		return nil, err
	}
	if migrate {
		if err := SaveConfig(disk); err != nil {
			return nil, err
		}
		log.Info("旧凭据已迁移至安全格式")
	}
	run.PrintConfig()
	return run, nil
}

func SaveConfig(c *Config) error {
	if c == nil || c.runtimeOnly {
		return errors.New("禁止写入运行时配置")
	}
	// 避免用旧页面、默认值或损坏配置覆盖其他进程的新版本。
	if c.exists {
		raw, err := os.ReadFile(configPath)
		if err != nil || c.digest != sha256.Sum256(raw) {
			return errors.New("配置已变化，请重新加载")
		}
	}
	out := *c
	if err := out.encrypt(systemKeys); err != nil {
		return err
	}
	b, err := json.MarshalIndent(&out, "", "    ")
	if err != nil {
		return err
	}
	if err := privatefs.Write(configPath, b, !c.exists); err != nil {
		return err
	}
	c.key, c.digest, c.exists = out.key, sha256.Sum256(b), true
	return nil
}

// SaveCookies 从磁盘重读并只更新会话值，绝不序列化登录使用的配置。
func SaveCookies(cookies Cookies) error {
	disk, _, err := load(false)
	if err != nil {
		return err
	}
	if disk.Cookies.JSESSIONID == cookies.JSESSIONID && disk.Cookies.Route == cookies.Route {
		return nil
	}
	disk.Cookies.JSESSIONID = cookies.JSESSIONID
	disk.Cookies.Route = cookies.Route
	return SaveConfig(disk)
}

func mask(v string) string {
	if v == "" {
		return "(未设置)"
	}
	return "******"
}

func (c *Config) PrintConfig() {
	log.Info("CAS 账号 / 密码", mask(c.CasLogin.Username), mask(c.CasLogin.Password))
	log.Info("NewJW 账号 / 密码", mask(c.NewjwLogin.Username), mask(c.NewjwLogin.Password))
	log.Info("SMTP 账号 / 授权码", mask(c.SmtpEmail.Username), mask(c.SmtpEmail.Password))
	log.Info("会话标识 / 路由", mask(c.Cookies.JSESSIONID), mask(c.Cookies.Route))
	log.Info("学年、学期", c.Time.XueNian, c.Time.XueQi)
	log.Info("扫码 / 蹲课 / 邮件启用状态", c.CasLogin.DingDingQrLoginEnabled, c.WaitCourse.Enabled, c.SmtpEmail.Enabled)
	log.Info("开始时间 / 查询间隔（秒）", c.StartTime, c.WaitCourse.Interval)
	if c.Course != nil {
		for _, name := range c.Course.Keys() {
			flag, _ := c.Course.Get(name)
			log.Info("课程 / 选择状态", name, flag)
		}
	}
}
