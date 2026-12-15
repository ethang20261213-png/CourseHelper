package login

import (
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/ethang20261213-png/CourseHelper/config"
)

type offline struct{ calls atomic.Int32 }

func (o *offline) RoundTrip(*http.Request) (*http.Response, error) {
	o.calls.Add(1)
	return nil, errors.New("模拟扫码初始化失败")
}

func TestNoEmptyFallback(t *testing.T) {
	var cfg config.Config
	if err := json.Unmarshal([]byte(config.DefaultConfig), &cfg); err != nil {
		t.Fatal(err)
	}
	transport := &offline{}
	old := http.DefaultTransport
	http.DefaultTransport = transport
	defer func() { http.DefaultTransport = old }()
	if _, err := Login(&cfg); err == nil || transport.calls.Load() != 1 {
		t.Fatal("扫码失败后不应继续使用空账号")
	}
}
