package safe

import (
	"net"
	"net/http"

	"fast-https/infra/logging"
	"fast-https/runtime/listener"
	"fast-https/runtime/response"
)

// AllowConn 是标准库 net/http 管线的连接级准入钩子（供 ConnFilterListener 在 Accept 前调用）。
// 仅检查直连 IP 黑名单与全局限流；拒绝时由调用方直接关闭底层连接，不分配 HTTP 解析资源。
func AllowConn(conn net.Conn) bool {
	if conn == nil || conn.RemoteAddr() == nil {
		return true
	}
	ip := normalizeIP(conn.RemoteAddr().String())
	if g_list.Contains(ip) {
		stats.blacklistRejected.Add(1)
		logRejectIP(ip, ReasonBlacklist, "http.blaklist")
		return false
	}
	stats.totalChecked.Add(1)
	if !g_ips.allow(ip) {
		stats.rateLimitRejected.Add(1)
		logRejectIP(ip, ReasonRateLimit, "servers_limit.limit")
		return false
	}
	return true
}

// CheckHTTPRequest 是 Phase 2（POST_READ）的请求级安全检查（黑名单 + 全局限流），
// 基于已剥离可信代理后的真实 clientIP 执行，同时覆盖 Keep-Alive 复用与 H2 多路复用流。
// 返回 false 表示已写出 403/429 响应并中止后续阶段。
func CheckHTTPRequest(r *http.Request, clientIP string, w http.ResponseWriter) bool {
	ip := normalizeIP(clientIP)
	if g_list.Contains(ip) {
		stats.blacklistRejected.Add(1)
		logRejectIP(ip, ReasonBlacklist, "http.blaklist")
		writeResponseToHTTP(w, http.StatusForbidden, response.DefaultBlackBan())
		return false
	}
	stats.totalChecked.Add(1)
	if !g_ips.allow(ip) {
		stats.rateLimitRejected.Add(1)
		logRejectIP(ip, ReasonRateLimit, "servers_limit.limit")
		writeResponseToHTTP(w, http.StatusTooManyRequests, response.DefaultTooMany())
		return false
	}
	return true
}

// CheckHTTPLocationLimit 是 Phase 5（PREACCESS）的单 location 限流检查。
// 返回 false 表示超限并已写出 429 响应。
func CheckHTTPLocationLimit(cfg *listener.ListenCfg, r *http.Request, clientIP string, w http.ResponseWriter) bool {
	if cfg == nil {
		return true
	}
	cl := CountLimitFor(cfg.ID)
	if cl == nil {
		return true
	}
	ip := normalizeIP(clientIP)
	if cl.Insert(ip) {
		return true
	}
	stats.locationRejected.Add(1)
	logRejectIP(ip, ReasonLocationLimit, "location.limit")
	writeResponseToHTTP(w, http.StatusTooManyRequests, response.DefaultTooMany())
	return false
}

func logRejectIP(ip, reason, rule string) {
	logging.Safe().Warn().
		Str(logging.FieldRemoteAddr, ip).
		Str(logging.FieldReason, reason).
		Str(logging.FieldRejectReason, reason).
		Str(logging.FieldRule, rule).
		Str(logging.FieldRemoteIP, ip).
		Msg("connection rejected")
}

func writeResponseToHTTP(w http.ResponseWriter, status int, res *response.Response) {
	if w == nil {
		return
	}
	if res != nil {
		for k, v := range res.Headers {
			if k == "Content-Length" || k == "Date" {
				continue
			}
			w.Header().Set(k, v)
		}
	}
	w.WriteHeader(status)
	if res != nil && len(res.Body) > 0 {
		_, _ = w.Write(res.Body)
	}
}
