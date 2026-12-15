package client

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/ethang20261213-png/CourseHelper/log"
)

const redacted = "[REDACTED]"

func redactHeaders(headers http.Header) http.Header {
	out := headers.Clone()
	for key := range out {
		switch strings.ToLower(key) {
		case "cookie", "set-cookie", "authorization", "proxy-authorization", "csrf-key", "csrf-value":
			out[key] = []string{redacted}
		default:
			// 未知的自定义头也可能携带凭据。
			out[key] = nil
		}
	}
	return out
}

func redactForm(body string) url.Values {
	values, err := url.ParseQuery(body)
	if err != nil {
		return nil
	}
	for key := range values {
		values[key] = []string{redacted}
	}
	return values
}

func debugRequest(req *http.Request, form string, status, size int) {
	if !log.DebugEnabled() {
		return
	}
	log.Request(req.Method, status, size, len(redactHeaders(req.Header)), len(redactForm(form)))
}
