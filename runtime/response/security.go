package response

import (
	"fast-https/config"
	"net/http"
	"strconv"
	"strings"
)

// ApplySecurityHeaders 在响应写出前统一补齐 security.headers 里的安全头。
// 幂等：模块已经写过同名头时不覆盖，因此重复调用安全。
// 默认只开 X-Content-Type-Options（无兼容风险），其余必须显式配置。
func ApplySecurityHeaders(res *Response) {
	if res == nil || res.Headers == nil {
		return
	}
	sec := config.Current().Security
	if sec.NoSniffEnabled() {
		setIfEmpty(res, "X-Content-Type-Options", "nosniff")
	}
	if sec == nil {
		return
	}
	setIfEmpty(res, "Strict-Transport-Security", sec.Headers.HSTS)
	setIfEmpty(res, "X-Frame-Options", sec.Headers.FrameOptions)
	setIfEmpty(res, "Referrer-Policy", sec.Headers.ReferrerPolicy)
	setIfEmpty(res, "Content-Security-Policy", sec.Headers.CSP)
}

func setIfEmpty(res *Response, key, value string) {
	if value == "" || res.Headers[key] != "" {
		return
	}
	res.SetHeader(key, value)
}

// ApplySecurityHeadersToHTTP 在标准库 http.Header 上按同一套 security.headers 策略补齐安全头。
// 必须在底层 ResponseWriter.WriteHeader 之前调用；幂等，不覆盖业务模块已显式设置的同名头。
func ApplySecurityHeadersToHTTP(h http.Header) {
	if h == nil {
		return
	}
	sec := config.Current().Security
	if sec.NoSniffEnabled() && h.Get("X-Content-Type-Options") == "" {
		h.Set("X-Content-Type-Options", "nosniff")
	}
	if sec == nil {
		return
	}
	setHTTPHeaderIfEmpty(h, "Strict-Transport-Security", sec.Headers.HSTS)
	setHTTPHeaderIfEmpty(h, "X-Frame-Options", sec.Headers.FrameOptions)
	setHTTPHeaderIfEmpty(h, "Referrer-Policy", sec.Headers.ReferrerPolicy)
	setHTTPHeaderIfEmpty(h, "Content-Security-Policy", sec.Headers.CSP)
}

func setHTTPHeaderIfEmpty(h http.Header, key, value string) {
	if value == "" || h.Get(key) != "" {
		return
	}
	h.Set(key, value)
}

// DefaultMethodNotAllowed 返回 405，并带上 location 允许的方法列表。
func DefaultMethodNotAllowed(allow []string) *Response {
	res := ResponseInit()
	res.SetFirstLine(405, "METHODNOTALLOWED")
	res.SetHeader("Server", "Fast-Https")
	res.SetHeader("Date", CachedDate())
	if len(allow) > 0 {
		res.SetHeader("Allow", strings.Join(allow, ", "))
	}

	res.SetHeader("Content-Type", "text/html")
	body := []byte(DefaultResponseBody("405 Method Not Allowed",
		"This location does not accept the request method."))
	res.SetHeader("Content-Length", strconv.Itoa(len(body)))
	res.SetBody(body)
	return res
}

// DefaultMisdirected 返回 421：Host 未匹配任何 server_name 且 host_check=enforce。
func DefaultMisdirected() *Response {
	res := ResponseInit()
	res.SetFirstLine(421, "MISDIRECTEDREQUEST")
	res.SetHeader("Server", "Fast-Https")
	res.SetHeader("Date", CachedDate())

	res.SetHeader("Content-Type", "text/html")
	body := []byte(DefaultResponseBody("421 Misdirected Request",
		"The request was sent to a server that cannot produce a response for this host."))
	res.SetHeader("Content-Length", strconv.Itoa(len(body)))
	res.SetBody(body)
	return res
}
