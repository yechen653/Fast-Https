// Package rewrite 在提供服务前按规则改写 URL。
package rewrite

import (
	"fast-https/config"
	"fast-https/core"
	"fast-https/runtime/dynlog"
	"fast-https/runtime/listener"
	"net/http"
	"strings"
)

// Register installs the redirect handler for location type rewrite.
func Register() {
	core.RegisterHandler(config.REWRITE, ReWriteFilter, ReWriteEvent, nil)
}

// resolveRedirectStatus 确定重定向状态码：
// 显式配置了合法状态码（301/302/307/308）时按配置返回；
// 未配置时 GET/HEAD 默认 302 Found（避免 301 永久缓存难以撤回），
// 非 GET/HEAD 方法（如 POST/PUT/DELETE）默认 307 Temporary Redirect 以保持原方法与请求体（STA-013）。
func resolveRedirectStatus(configured int, ev *core.Event) int {
	switch configured {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return configured
	}
	if ev != nil && ev.RR.Req != nil {
		method := strings.ToUpper(strings.TrimSpace(ev.RR.Req.Method))
		if method != "" && method != http.MethodGet && method != http.MethodHead {
			return http.StatusTemporaryRedirect
		}
	}
	return http.StatusFound
}

func rewriteInfo(ev *core.Event, path string, configuredStatus int) {
	code := resolveRedirectStatus(configuredStatus, ev)
	reason := http.StatusText(code)
	if reason == "" {
		reason = "Found"
	}
	ev.RR.Res.SetFirstLine(code, reason)
	ev.RR.Res.SetHeader("Location", path)
	ev.RR.Res.SetHeader("Content-Length", "0")
	ev.RR.Res.SetHeader("Connection", "close")
	log := dynlog.DynLogger{}
	log.Status(code)
	log.Size(0)
	dynlog.Log(&log, ev)
	ev.WriteResponseClose(nil)
}

/*
 *************************************
 ****** Interfaces are as follows ****
 *************************************
 */

func ReWriteFilter(cfg *listener.ListenCfg, ev *core.Event) bool {
	return true
}

func ReWriteEvent(cfg *listener.ListenCfg, ev *core.Event) {
	rewriteInfo(ev, cfg.ReWrite, cfg.ReWriteStatus)
}

// ServeHTTP 是标准库 net/http 管线的 Phase 7（CONTENT）外部重定向处理器。
// 复用与旧引擎一致的方法感知状态码策略（未显式配置时 GET/HEAD→302，其他方法→307），
// 访问日志与安全响应头由外层 Pipeline + StatusWriter 统一处理。
func ServeHTTP(cfg *listener.ListenCfg, w http.ResponseWriter, r *http.Request) {
	code := resolveHTTPStatus(cfg.ReWriteStatus, r)
	w.Header().Set("Location", cfg.ReWrite)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(code)
}

func resolveHTTPStatus(configured int, r *http.Request) int {
	switch configured {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return configured
	}
	if r != nil {
		m := strings.ToUpper(strings.TrimSpace(r.Method))
		if m != "" && m != http.MethodGet && m != http.MethodHead {
			return http.StatusTemporaryRedirect
		}
	}
	return http.StatusFound
}
