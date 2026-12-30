package proxy

import (
	"fast-https/core"
	"fast-https/infra/logging"
	"fast-https/modules/cache"
	"fast-https/runtime/listener"
	"fast-https/runtime/request"
	"fast-https/runtime/response"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sync/singleflight"
)

// cacheFlight 按缓存键合并并发回源请求，防止热点缓存过期瞬间击穿上游（CACHE-009）。
var cacheFlight singleflight.Group

// bgRevalidateInflight 记录正在后台异步刷新的缓存键，确保同一 key 在
// stale-while-revalidate 窗口内高并发命中时最多只触发 1 次后台回源（CACHE-011）。
var bgRevalidateInflight sync.Map

type coalescedResult struct {
	status    int
	firstLine string
	headers   map[string]string
	body      []byte
	shareable bool
	leaderEv  *core.Event
	dialFail  bool
}

// canCoalesce 判断当前请求是否允许参与 singleflight 合并。
// 仅放行可进入共享缓存的普通 GET 请求；HEAD、带认证、no-cache/no-store 与协议升级一律不合并。
func (pc *ProxyCache) canCoalesce(ev *core.Event) (string, bool) {
	if pc == nil || ev == nil || ev.Upgrade != "" || ev.RR.Req == nil {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(ev.RR.Req.Method), "GET") {
		return "", false
	}
	if pc.clientDisablesCache(ev) || ev.RR.Req.HeaderFold("Authorization") != "" {
		return "", false
	}
	key := pc.CacheKey(ev)
	if key == "" {
		return "", false
	}
	return key, true
}

// cloneResponse 为每个等待协程构造独立的 *response.Response 副本，
// 防止后续 compressResponse 原地修改 Headers/Body 引发并发写 map 崩溃或内容串扰。
func (r *coalescedResult) cloneResponse() *response.Response {
	res := response.ResponseInit()
	res.FirstLine = r.firstLine
	for k, v := range r.headers {
		res.Headers[k] = v
	}
	res.SetHeader("Server", "Fast-Https")
	res.SetHeader("Date", response.CachedDate())
	res.SetHeader("Content-Length", strconv.Itoa(len(r.body)))
	res.Body = append([]byte(nil), r.body...)
	return res
}

// fetchCoalesced 对可缓存的 GET 请求按键执行 singleflight 合并回源。
// 若 staleEntry 非 nil 且上游建连失败、读写失败或返回 RFC 5861 §4 规定的 500/502/503/504，
// 则使用陈旧缓存兜底返回（stale-if-error）。
// 返回 true 表示当前请求的响应已写出；返回 false 表示该响应不可共享（如上游返回 private/Set-Cookie/Vary），
// 调用方应回退到普通单请求回源路径。
func fetchCoalesced(cfg *listener.ListenCfg, pc *ProxyCache, ev *core.Event, key string, staleEntry *cache.CacheEntry) bool {
	val, err, _ := cacheFlight.Do(key, func() (any, error) {
		peers, probes := orderPeers(cfg, ev, activePeers(cfg))
		tried := make(map[string]bool, len(peers))
		defer releaseUnusedProbes(probes, tried)
		for _, addr := range peers {
			tried[addr] = true
			doneInflight := trackPeerInflight(addr)
			one := *cfg
			one.ProxyAddr = addr
			one.ProxyPeers = nil
			p, derr := getProxy(ev, &ev.RR, &one)
			if derr != nil {
				doneInflight()
				recordPeerFailure(addr, cfg.ProxyUpstream)
				logging.ConsoleLog.Error().Msgf("proxy: cannot dial upstream %q (path=%s): %v", addr, ev.RR.Req.Path, derr)
				continue
			}
			req := peerRequest(&one, ev)
			status, rerr := p.getDataFromServer(ev, req)
			doneInflight()
			if rerr != nil {
				p.Close()
				recordPeerFailure(addr, cfg.ProxyUpstream)
				return &coalescedResult{leaderEv: ev}, rerr
			}
			releaseProxy(p)

			cacheable := !pc.responseDisablesCache(ev.RR.Res) && pc.ExpireFor(status) > 0
			if cacheable {
				pc.Store(ev, status)
			}
			hasVary := strings.TrimSpace(ev.RR.Res.GetHeader("Vary")) != ""
			hasSetCookie := strings.TrimSpace(ev.RR.Res.GetHeader("Set-Cookie")) != ""
			shareable := cacheable && !hasVary && !hasSetCookie

			res := &coalescedResult{
				status:    status,
				firstLine: ev.RR.Res.FirstLine,
				shareable: shareable,
				leaderEv:  ev,
			}
			if shareable {
				res.headers = cacheableHeaders(ev.RR.Res.Headers)
				res.body = append([]byte(nil), ev.RR.Res.Body...)
			}
			return res, nil
		}
		return &coalescedResult{leaderEv: ev, dialFail: true}, nil
	})

	res, _ := val.(*coalescedResult)
	if err != nil {
		if staleEntry != nil {
			serveStaleFallback(cfg, pc, ev, staleEntry)
			return true
		}
		ev.RR.Res = proxyErrorResponse(err)
		ev.WriteResponseClose(nil)
		return true
	}
	if res == nil || res.dialFail {
		if staleEntry != nil {
			serveStaleFallback(cfg, pc, ev, staleEntry)
			return true
		}
		ev.RR.Res = DialFailureResponse(cfg)
		ev.WriteResponseClose(nil)
		return true
	}
	if staleEntry != nil && isStaleIfErrorStatus(res.status) {
		serveStaleFallback(cfg, pc, ev, staleEntry)
		return true
	}
	if res.leaderEv == ev {
		compressResponse(cfg, ev)
		logProxyAccess(ev, res.status, len(ev.RR.Res.Body))
		writeProxyResponse(ev)
		return true
	}
	if !res.shareable {
		// 上游返回 private/Set-Cookie/Vary 等不可共享响应：等待者各自回源，避免私有数据泄露。
		return false
	}
	ev.RR.Res = res.cloneResponse()
	compressResponse(cfg, ev)
	logProxyAccess(ev, res.status, len(ev.RR.Res.Body))
	writeProxyResponse(ev)
	return true
}

func serveStaleFallback(cfg *listener.ListenCfg, pc *ProxyCache, ev *core.Event, staleEntry *cache.CacheEntry) {
	status := pc.ServeStaleEntry(ev, staleEntry)
	compressResponse(cfg, ev)
	logProxyAccess(ev, status, len(ev.RR.Res.Body))
	writeProxyResponse(ev)
}

// triggerBackgroundRevalidate 在 stale-while-revalidate 窗口内按 key 单飞触发后台异步回源。
// 调用前必须仍在请求上下文中，先快照请求字段再启动协程，避免与 ev 复用/关闭竞争。
func triggerBackgroundRevalidate(cfg *listener.ListenCfg, pc *ProxyCache, ev *core.Event, key string) {
	if cfg == nil || pc == nil || ev == nil || ev.RR.Req == nil || key == "" {
		return
	}
	if _, loaded := bgRevalidateInflight.LoadOrStore(key, struct{}{}); loaded {
		return
	}

	cfgCopy := *cfg
	reqCopy := cloneRequestForRevalidate(ev.RR.Req)
	pathLoc := ev.RR.PathLocation
	lisInfo := ev.LisInfo

	go func() {
		defer bgRevalidateInflight.Delete(key)
		bgEv := &core.Event{LisInfo: lisInfo}
		bgEv.RR.Req = reqCopy
		bgEv.RR.Res = response.ResponseInit()
		bgEv.RR.PathLocation = pathLoc
		core.DefaultParseCommandHandler(&cfgCopy, bgEv)

		peers, probes := orderPeers(&cfgCopy, bgEv, activePeers(&cfgCopy))
		tried := make(map[string]bool, len(peers))
		defer releaseUnusedProbes(probes, tried)

		for _, addr := range peers {
			tried[addr] = true
			doneInflight := trackPeerInflight(addr)
			one := cfgCopy
			one.ProxyAddr = addr
			one.ProxyPeers = nil
			p, derr := getProxy(bgEv, &bgEv.RR, &one)
			if derr != nil {
				doneInflight()
				recordPeerFailure(addr, cfgCopy.ProxyUpstream)
				continue
			}
			reqBytes := peerRequest(&one, bgEv)
			status, rerr := p.getDataFromServer(bgEv, reqBytes)
			doneInflight()
			if rerr != nil {
				p.Close()
				recordPeerFailure(addr, cfgCopy.ProxyUpstream)
				continue
			}
			releaseProxy(p)
			if !isStaleIfErrorStatus(status) {
				pc.Store(bgEv, status)
			}
			return
		}
	}()
}

func cloneRequestForRevalidate(src *request.Request) *request.Request {
	dst := request.RequestInit(false)
	dst.Method = src.Method
	dst.Path = src.Path
	dst.Protocol = src.Protocol
	if dst.Protocol == "" {
		dst.Protocol = "HTTP/1.1"
	}
	for k, v := range src.Headers {
		dst.Headers[k] = v
	}
	return dst
}
