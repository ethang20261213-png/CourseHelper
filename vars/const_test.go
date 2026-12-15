package vars

import (
	"regexp"
	"strings"
	"testing"
)

func TestDefaultUserAgent(t *testing.T) {
	allowed := make(map[string]bool)
	forbidden := regexp.MustCompile(`(?i)bot|spider|crawl|scrap|https?:|://|www\.`)
	for _, ua := range desktopAgents {
		if allowed[ua] || forbidden.MatchString(ua) || !strings.HasPrefix(ua, "Mozilla/5.0 (") ||
			(!strings.Contains(ua, "Windows NT") && !strings.Contains(ua, "Macintosh")) ||
			(!strings.Contains(ua, "Chrome/") && !strings.Contains(ua, "Version/26.")) ||
			!strings.Contains(ua, " Safari/") {
			t.Fatal("白名单存在重复项或非预期浏览器标识")
		}
		allowed[ua] = true
	}
	if len(allowed) < 6 || len(allowed) > 8 {
		t.Fatal("白名单应包含 6 至 8 个桌面浏览器标识")
	}
	for i := 0; i < 128; i++ {
		if !allowed[DefaultUserAgent()] {
			t.Fatal("返回了白名单外的浏览器标识")
		}
	}
}
