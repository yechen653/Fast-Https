package pipeline

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"

	"fast-https/config"
	"fast-https/infra/logging"
	"fast-https/runtime/listener"
	"fast-https/runtime/metrics"
	"fast-https/runtime/request"
)

// MaxInternalRewrites 限制单次请求允许执行内部 Rewrite 的最大跳转次数，防止配置成环导致死循环。
const MaxInternalRewrites = 10

// RequestState 是单个请求在固定 7 阶段之间传递的轻量上下文（栈上分配，零 context.WithValue 开销）。
type RequestState struct {
	ClientIP       string
	OrigPath       string
	NormalizedPath string
	Location       *listener.ListenCfg
	PathMatchLoc   []int
	RewriteLoops   int
	Rejected       bool
	ACMEHandled    bool
	CacheLookup    bool
	CacheHit       bool
}

// ContentHandler 是 Phase 7（CONTENT）的终结业务处理器签名（static / proxy / rewrite / devmod）。
type ContentHandler func(cfg *listener.ListenCfg, st *RequestState, w http.ResponseWriter, r *http.Request)

// Hooks 将可插拔安全与业务模块以函数钩子注入固定阶段管线，
// 严格遵守分层架构约束：runtime/pipeline 不反向 import modules/*。
type Hooks struct {
	// Phase 2 (POST_READ)：请求级黑名单与全局限流复检（Keep-Alive / H2 多路复用 / 受信代理真实 IP）。
	// 返回 false 表示已写出拒绝响应并中止后续阶段。
	CheckRequestFilter func(r *http.Request, clientIP string, w http.ResponseWriter) bool

	// Phase 3 (ACME)：拦截 /.well-known/acme-challenge/。返回 true 表示已处理完毕。
	HandleACME func(w http.ResponseWriter, r *http.Request) bool

	// Phase 5 (PREACCESS)：单 location 限流检查。返回 false 表示已写出 429 并中止。
	CheckLocationLimit func(cfg *listener.ListenCfg, r *http.Request, clientIP string, w http.ResponseWriter) bool

	// Phase 6a (ACCESS)：Basic Auth 鉴权。返回 false 表示已写出 401 并中止。
	CheckAuth func(cfg *listener.ListenCfg, r *http.Request, w http.ResponseWriter) bool

	// Phase 6b (ACCESS)：WAF 检查。返回 false 表示已写出 403 并中止。
	CheckWAF func(cfg *listener.ListenCfg, r *http.Request, clientIP string, w http.ResponseWriter) bool

	// Phase 7 (CONTENT)：按 ListenCfg.Type 分发的终结处理器表。
	ContentHandlers map[uint16]ContentHandler

	// Phase 1 (LOG)：请求结束时统一记录访问日志。
	OnAccessLog func(st *RequestState, status int, written int64, dur time.Duration, r *http.Request)
}

// Pipeline 实现标准库 http.Handler，内部按 Nginx 风格固定 7 阶段有序调度每个请求。
// 安全检查顺序由调度器硬性保证，避免中间件装配顺序错误导致鉴权/WAF 绕过。
type Pipeline struct {
	lis   *listener.Listener
	hooks Hooks
}

// New 构造一个绑定到指定监听器的固定阶段管线。
func New(lis *listener.Listener, hooks Hooks) *Pipeline {
	return &Pipeline{
		lis:   lis,
		hooks: hooks,
	}
}

// ServeHTTP 按固定 7 阶段处理单个 HTTP/1.1 或 HTTP/2 请求：
//
//	Phase 1 (LOG/METRICS)  -> defer 统一记账、指标上报与 panic 恢复
//	Phase 2 (POST_READ)    -> 剥离可信代理真实 IP，复检请求级黑名单与全局限流
//	Phase 3 (ACME)         -> 拦截 ACME HTTP-01 挑战
//	Phase 4 (FIND_CONFIG + REWRITE) -> NormalizePath、路由匹配与最多 10 次内部 Rewrite 循环
//	Phase 5 (PREACCESS)    -> AllowMethods 校验与路径级限流
//	Phase 6 (ACCESS)       -> BasicAuth 与 WAF 检查
//	Phase 7 (CONTENT)      -> 分发到注册的终结业务处理器
func (p *Pipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// ---------- Phase 1: LOG / METRICS / PANIC RECOVER ----------
	if p.lis != nil {
		p.lis.BeginRequest()
		defer p.lis.EndRequest()
	}
	metrics.RequestBegin()
	started := time.Now()

	sw := acquireStatusWriter(w)
	defer releaseStatusWriter(sw)

	var st RequestState
	var siteCounter *metrics.SiteCounter

	defer func() {
		if rec := recover(); rec != nil {
			logging.ConsoleLog.Error().
				Interface("panic", rec).
				Str("path", r.URL.Path).
				Bytes("stack", debug.Stack()).
				Msg("pipeline: recovered panic in request handler")
			if !sw.wroteHeader {
				http.Error(sw, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
		}
		dur := time.Since(started)
		metrics.ObserveDuration(dur)

		status := sw.Status()
		if status == 0 {
			status = http.StatusOK
		}
		firstLine := fmt.Sprintf("%s %d %s", r.Proto, status, http.StatusText(status))
		metrics.RequestEnd(firstLine)

		var inBytes uint64
		if r.ContentLength > 0 {
			inBytes = uint64(r.ContentLength)
		}
		outBytes := uint64(sw.Written())
		if siteCounter != nil {
			siteCounter.End(firstLine, dur, st.Rejected, inBytes, outBytes, st.CacheLookup, st.CacheHit)
		} else if !st.ACMEHandled {
			metrics.RecordUnattributed(firstLine, dur, st.Rejected)
		}

		if p.hooks.OnAccessLog != nil {
			p.hooks.OnAccessLog(&st, status, sw.Written(), dur, r)
		}
	}()

	// ---------- Phase 2: POST_READ (Real IP + Request-Level Filter) ----------
	st.ClientIP = ResolveClientIP(r)
	if p.hooks.CheckRequestFilter != nil && !p.hooks.CheckRequestFilter(r, st.ClientIP, sw) {
		st.Rejected = true
		metrics.NoteRejected()
		return
	}

	// ---------- Phase 3: ACME HTTP-01 ----------
	if p.hooks.HandleACME != nil && p.hooks.HandleACME(sw, r) {
		st.ACMEHandled = true
		return
	}

	// ---------- Phase 4: FIND_CONFIG + INTERNAL REWRITE LOOP ----------
	st.OrigPath = r.URL.Path
	normPath, ok := request.NormalizePath(r.URL.Path)
	if !ok {
		st.Rejected = true
		http.Error(sw, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	st.NormalizedPath = normPath
	r.URL.Path = normPath

	var matched *listener.ListenCfg
	for {
		cfg, loc := p.matchLocation(r.Host, st.NormalizedPath)
		if cfg == nil {
			http.NotFound(sw, r)
			return
		}
		matched = cfg
		st.Location = cfg
		st.PathMatchLoc = loc
		if siteCounter == nil {
			siteCounter = metrics.SiteBegin(cfg.ServerName)
		}

		if cfg.Type == config.REWRITE && strings.EqualFold(cfg.ReWriteMode, "internal") {
			if st.RewriteLoops >= MaxInternalRewrites {
				st.Rejected = true
				logging.ConsoleLog.Warn().
					Str("host", r.Host).
					Str("path", st.NormalizedPath).
					Int("loops", st.RewriteLoops).
					Msg("pipeline: internal rewrite exceeded maximum loop count")
				http.Error(sw, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			st.RewriteLoops++
			targetPath, targetQuery, hasQuery := strings.Cut(strings.TrimSpace(cfg.ReWrite), "?")
			nextPath, valid := request.NormalizePath(targetPath)
			if !valid {
				st.Rejected = true
				http.Error(sw, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			st.NormalizedPath = nextPath
			r.URL.Path = nextPath
			if hasQuery {
				r.URL.RawQuery = targetQuery
			}
			continue
		}
		break
	}

	// ---------- Phase 5: PREACCESS (AllowMethods + Location Limit) ----------
	if len(matched.AllowMethods) > 0 && !methodAllowed(r.Method, matched.AllowMethods) {
		st.Rejected = true
		sw.Header().Set("Allow", strings.Join(matched.AllowMethods, ", "))
		http.Error(sw, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if p.hooks.CheckLocationLimit != nil && !p.hooks.CheckLocationLimit(matched, r, st.ClientIP, sw) {
		st.Rejected = true
		metrics.NoteRejected()
		return
	}

	// ---------- Phase 6: ACCESS (BasicAuth + WAF) ----------
	if p.hooks.CheckAuth != nil && !p.hooks.CheckAuth(matched, r, sw) {
		st.Rejected = true
		metrics.NoteRejected()
		return
	}
	if p.hooks.CheckWAF != nil && !p.hooks.CheckWAF(matched, r, st.ClientIP, sw) {
		st.Rejected = true
		metrics.NoteRejected()
		return
	}

	// ---------- Phase 7: CONTENT ----------
	handler := p.hooks.ContentHandlers[matched.Type]
	if handler == nil {
		http.Error(sw, http.StatusText(http.StatusNotImplemented), http.StatusNotImplemented)
		return
	}
	handler(matched, &st, sw, r)
}

func (p *Pipeline) matchLocation(host, reqPath string) (*listener.ListenCfg, []int) {
	if p.lis == nil {
		return nil, nil
	}
	cfgs := p.lookupHostCfgs(host)
	best := -1
	bestLen := 0
	bestAtStart := false
	var bestRes []int

	for i := range cfgs {
		if cfgs[i].PathRe == nil {
			continue
		}
		res := cfgs[i].PathRe.FindStringIndex(reqPath)
		if res == nil {
			continue
		}
		atStart := res[0] == 0
		length := res[1] - res[0]
		better := false
		switch {
		case best < 0:
			better = true
		case atStart != bestAtStart:
			better = atStart
		case length > bestLen:
			better = true
		}
		if better {
			best, bestLen, bestAtStart, bestRes = i, length, atStart, res
		}
	}
	if best < 0 {
		return nil, nil
	}
	cfg := cfgs[best]
	return &cfg, bestRes
}

func (p *Pipeline) lookupHostCfgs(rawHost string) []listener.ListenCfg {
	hosts := p.lis.Hosts()
	host := strings.ToLower(strings.TrimSpace(rawHost))
	if host != "" {
		if cfgs, ok := hosts[host]; ok {
			return cfgs
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			if cfgs, ok := hosts[h]; ok {
				return cfgs
			}
		} else if p.lis.Port != "" {
			if cfgs, ok := hosts[host+":"+p.lis.Port]; ok {
				return cfgs
			}
		}
	}
	return p.lis.DefaultHosts()
}

func methodAllowed(method string, allowed []string) bool {
	for _, m := range allowed {
		if strings.EqualFold(m, method) {
			return true
		}
		// RFC 9110 §9.3.2：允许 GET 时同时放行 HEAD。
		if strings.EqualFold(method, http.MethodHead) && strings.EqualFold(m, http.MethodGet) {
			return true
		}
	}
	return false
}

// ResolveClientIP 按 proxy.real_ip_header + set_real_ip_from/trusted_proxies 配置，
// 从右向左剥离可信代理跳数，解析真实客户端 IP（防止客户端伪造 X-Forwarded-For 最左侧地址）。
func ResolveClientIP(r *http.Request) string {
	remoteIP := stripHostPort(r.RemoteAddr)
	if remoteIP == "" {
		return ""
	}
	proxyCfg := config.Current().Proxy
	hdrName := proxyCfg.EffectiveRealIPHeader()
	if hdrName == "" || !proxyCfg.IsRealIPTrusted(remoteIP) {
		return remoteIP
	}
	rawVals := r.Header.Values(hdrName)
	if len(rawVals) == 0 {
		return remoteIP
	}
	// 合并多条同名头并按逗号拆分为跳数列表，从右向左剥离可信代理。
	var hops []string
	for _, v := range rawVals {
		for _, part := range strings.Split(v, ",") {
			if item := strings.TrimSpace(part); item != "" {
				hops = append(hops, item)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		cand := stripHostPort(hops[i])
		addr, err := netip.ParseAddr(cand)
		if err != nil {
			return remoteIP
		}
		normalized := addr.Unmap().String()
		if !proxyCfg.IsRealIPTrusted(normalized) {
			return normalized
		}
		if i == 0 {
			return normalized
		}
	}
	return remoteIP
}

func stripHostPort(addr string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	if parsed, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return parsed.Unmap().String()
	}
	return strings.Trim(s, "[]")
}
