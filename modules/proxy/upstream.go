package proxy

import (
	"fast-https/config"
	"fast-https/infra/timeutil"
	"fast-https/runtime/listener"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxFails    = 3
	defaultFailTimeout = 30 * time.Second
)

// Upstream 表示单个反向代理后端节点及其并发安全的运行期健康与负载状态。
type Upstream struct {
	Addr      string
	ProxyType int
	PassPath  string
	Weight    int
	SSL       config.ProxySSL

	activeConns     atomic.Int64
	consecFails     atomic.Int32
	unhealthyUntil  atomic.Int64 // UnixNano，0 表示健康
	halfOpenProbing atomic.Bool  // CAS 单票半开探活，防止冷却到期惊群
	activeUnhealthy atomic.Bool  // 主动健康检查标记
}

// NewUpstream 从配置目标构造一个上游节点。
func NewUpstream(t config.UpstreamTarget, ssl config.ProxySSL) *Upstream {
	w := t.Weight
	if w <= 0 {
		w = 1
	}
	return &Upstream{
		Addr:      normalizeUpstreamAddr(t.Addr, int(t.ProxyType)),
		ProxyType: int(t.ProxyType),
		PassPath:  t.PassPath,
		Weight:    w,
		SSL:       ssl,
	}
}

// TryAcquire 判断节点当前是否可接收请求。
// 返回 ok=true 表示可用；probing=true 表示当前请求抢到了半开恢复的唯一探活门票，
// 请求结束后必须通过 MarkSuccess/MarkFail 归还探活状态。
func (u *Upstream) TryAcquire(now time.Time) (ok bool, probing bool) {
	if u.activeUnhealthy.Load() {
		return false, false
	}
	until := u.unhealthyUntil.Load()
	if until == 0 {
		return true, false
	}
	if now.UnixNano() < until {
		return false, false
	}
	// 冷却期已过：仅允许 1 个请求通过 CAS 抢到半开探活权，其余并发绕开走健康节点。
	if u.halfOpenProbing.CompareAndSwap(false, true) {
		return true, true
	}
	return false, false
}

// IsHealthy 仅做只读健康查询（不抢探活票，供观测与测试使用）。
func (u *Upstream) IsHealthy(now time.Time) bool {
	if u.activeUnhealthy.Load() {
		return false
	}
	until := u.unhealthyUntil.Load()
	return until == 0 || now.UnixNano() >= until
}

// ActiveConns 返回该节点当前在途请求数。
func (u *Upstream) ActiveConns() int64 { return u.activeConns.Load() }

// MarkSuccess 记录一次成功响应：清零失败计数并结束半开状态。
func (u *Upstream) MarkSuccess(wasProbing bool) {
	u.consecFails.Store(0)
	u.unhealthyUntil.Store(0)
	if wasProbing {
		u.halfOpenProbing.Store(false)
	}
}

// MarkFail 记录一次失败（拨号失败、TLS 握手失败、读超时或连接中断）。
// maxFails <= 0 表示关闭被动摘除。
func (u *Upstream) MarkFail(maxFails int, failTimeout time.Duration, wasProbing bool, now time.Time) {
	if wasProbing {
		// 半开探活失败：直接重新进入一个冷却期并释放探活票。
		if failTimeout <= 0 {
			failTimeout = defaultFailTimeout
		}
		u.unhealthyUntil.Store(now.Add(failTimeout).UnixNano())
		u.consecFails.Store(0)
		u.halfOpenProbing.Store(false)
		return
	}
	if maxFails <= 0 {
		return
	}
	if failTimeout <= 0 {
		failTimeout = defaultFailTimeout
	}
	if int(u.consecFails.Add(1)) >= maxFails {
		u.unhealthyUntil.Store(now.Add(failTimeout).UnixNano())
		u.consecFails.Store(0)
	}
}

// UpstreamGroup 表示一条 location 对应的多上游池与调度/故障转移策略。
type UpstreamGroup struct {
	Nodes       []*Upstream
	Selector    Selector
	MaxFails    int
	FailTimeout time.Duration
	Retry       int
	HealthCheck *config.HealthCheckConfig
}

// NewUpstreamGroup 根据 ListenCfg 构建上游池。
func NewUpstreamGroup(cfg *listener.ListenCfg) *UpstreamGroup {
	targets := cfg.ProxyUpstreams
	if len(targets) == 0 && cfg.ProxyAddr != "" {
		targets = []config.UpstreamTarget{{
			Addr:      cfg.ProxyAddr,
			ProxyType: cfg.Type,
			PassPath:  cfg.ProxyPassPath,
			Weight:    1,
		}}
	}
	nodes := make([]*Upstream, 0, len(targets))
	for _, t := range targets {
		nodes = append(nodes, NewUpstream(t, cfg.ProxySSL))
	}

	upCfg := cfg.ProxyUpstream
	maxFails := upCfg.MaxFails
	if maxFails == 0 {
		maxFails = defaultMaxFails
	} else if maxFails < 0 {
		maxFails = 0 // 显式负数表示关闭被动摘除
	}

	failTimeout := defaultFailTimeout
	if secs := timeutil.ParseTime(strings.TrimSpace(upCfg.FailTimeout)); secs > 0 {
		failTimeout = time.Duration(secs) * time.Second
	}

	retry := upCfg.Retry
	if retry == 0 && len(nodes) > 1 {
		retry = 1
	}

	return &UpstreamGroup{
		Nodes:       nodes,
		Selector:    newSelector(upCfg.Policy, nodes),
		MaxFails:    maxFails,
		FailTimeout: failTimeout,
		Retry:       retry,
		HealthCheck: upCfg.HealthCheck,
	}
}

// Select 从上游池中选出一个可用节点。
func (g *UpstreamGroup) Select(clientIP string, excluded map[int]bool) (int, *Upstream, bool) {
	return g.Selector.Select(g.Nodes, clientIP, excluded, timeNow())
}

// 全局上游池缓存：按 location 指纹缓存 UpstreamGroup，使并发请求共享健康状态与轮询游标。
var (
	groupCacheMu sync.RWMutex
	groupCache   = map[string]*UpstreamGroup{}
)

func upstreamGroupKey(cfg *listener.ListenCfg) string {
	var b strings.Builder
	b.WriteString(cfg.ServerName)
	b.WriteByte('|')
	b.WriteString(cfg.Path)
	b.WriteByte('|')
	b.WriteString(cfg.ProxyUpstream.Policy)
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(cfg.ProxyUpstream.MaxFails))
	b.WriteByte('|')
	b.WriteString(cfg.ProxyUpstream.FailTimeout)
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(cfg.ProxyUpstream.Retry))
	for _, t := range cfg.ProxyUpstreams {
		b.WriteByte('|')
		b.WriteString(t.Addr)
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(int(t.ProxyType)))
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(t.Weight))
	}
	if len(cfg.ProxyUpstreams) == 0 {
		b.WriteByte('|')
		b.WriteString(cfg.ProxyAddr)
	}
	return b.String()
}

func getUpstreamGroup(cfg *listener.ListenCfg) *UpstreamGroup {
	key := upstreamGroupKey(cfg)
	groupCacheMu.RLock()
	g, ok := groupCache[key]
	groupCacheMu.RUnlock()
	if ok {
		return g
	}

	groupCacheMu.Lock()
	defer groupCacheMu.Unlock()
	if g, ok = groupCache[key]; ok {
		return g
	}
	g = NewUpstreamGroup(cfg)
	groupCache[key] = g
	return g
}

// isIdempotentMethod 判断 HTTP 方法是否幂等（RFC 9110 §9.2.2）。
// 已发出请求体后读上游失败时，只有幂等方法可以自动重试其他上游节点。
func isIdempotentMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS", "PUT", "DELETE", "TRACE":
		return true
	default:
		return false
	}
}
