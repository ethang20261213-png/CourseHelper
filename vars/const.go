// 安全版版本标识。
package vars

import "github.com/corpix/uarand"

// Version 当前版本
const Version = "v1.0.0"

// DefaultUserAgent returns a randomly selected browser User-Agent.
func DefaultUserAgent() string {
	return uarand.GetRandom()
}
