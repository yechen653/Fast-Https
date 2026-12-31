package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"

	"fast-https/config"
	"fast-https/infra/logging"
	"fast-https/modules/cache"
	"fast-https/modules/compress"
	"fast-https/runtime/listener"
	"fast-https/runtime/response"
)

// ServeHTTP 是标准库 net/http 管线的 Phase 7（CONTENT）原生反向代理处理器。
//
// 复用既有核心资产：
//   - activePeers + orderPeersForClient（drain、weighted_rr / least_conn / ip_hash、被动熔断与 CAS 单探针半开恢复）
//   - buildUpstreamTLSConfig（ProxySSL 自定义 CA 池缓存 / SNI / InsecureSkipVerify 审计）
//   - modules/cache（缓存键、两级 Vary 匹配、RFC 9110 §13.2.2 304）
//   - hopByHopHeaders + isProtectedHeader（防 Connection 剥离 XFF/Host 走私）
//
// 传输层使用按 ProxySSL 隔离缓存的 *http.Transport（DisableCompression: true）：
//   - 不可缓存响应直接流式 io.Copy 透传，避免大响应体内存放大；
//   - WebSocket 升级交由标准库 httputil.ReverseProxy 原生完成 101 Switching Protocols 双向转发。
func ServeHTTP(cfg *listener.ListenCfg, clientIP string, pathMatchLoc []int, w http.ResponseWriter, r *http.Request) (cacheLookup, cacheHit bool) {
	if cfg == nil || r == nil {
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return false, false
	}

	scheme := "http"
	if cfg.Type == config.PROXY_HTTPS {
		scheme = "https"
	}

	// 1. WebSocket 协议升级走 httputil.ReverseProxy 原生 101 双向隧道。
	if isWebSocketUpgradeHTTP(r) {
		serveWebSocketReverseProxy(cfg, scheme, clientIP, pathMatchLoc, w, r)
		return false, false
	}

	// 2. 代理缓存查询（含 Vary 两级匹配与 304 条件判断）。
	var pc *ProxyCache
	if cfg.ProxyCache != "" {
		zone, _ := config.Current().CacheZoneByName(cfg.ProxyCache)
		pc = NewProxyCache(zone)
		lookup, hit := pc.serveHTTP(cfg, w, r)
		cacheLookup = lookup
		if hit {
			return true, true
		}
	}

	// 3. 多上游选路与故障转移。
	peers, probes := orderPeersForClient(cfg, clientIP, activePeers(cfg))
	tried := make(map[string]bool, len(peers))
	defer releaseUnusedProbes(probes, tried)

	for i, addr := range peers {
		tried[addr] = true
		doneInflight := trackPeerInflight(addr)

		tr, err := getHTTPTransport(scheme, addr, cfg.ProxySSL)
		if err != nil {
			doneInflight()
			recordPeerFailure(addr, cfg.ProxyUpstream)
			logging.ConsoleLog.Error().Err(err).Str("upstream", addr).Msg("proxy: build upstream transport failed")
			continue
		}

		outReq := buildOutboundHTTPRequest(cfg, scheme, addr, clientIP, pathMatchLoc, r)
		resp, err := tr.RoundTrip(outReq)
		if err != nil {
			doneInflight()
			recordPeerFailure(addr, cfg.ProxyUpstream)
			logging.ConsoleLog.Error().Err(err).Str("upstream", addr).Str("path", r.URL.Path).Msg("proxy: upstream roundtrip failed")
			if i+1 < len(peers) && canReplay(r.Method) {
				continue
			}
			break
		}

		recordPeerSuccess(addr)
		writeUpstreamResponseHTTP(cfg, pc, w, r, resp)
		_ = resp.Body.Close()
		doneInflight()
		return cacheLookup, false
	}

	writeProxyDialFailureHTTP(cfg, w)
	return cacheLookup, false
}

func isWebSocketUpgradeHTTP(r *http.Request) bool {
	if r == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

func serveWebSocketReverseProxy(cfg *listener.ListenCfg, scheme, clientIP string, pathMatchLoc []int, w http.ResponseWriter, r *http.Request) {
	peers, probes := orderPeersForClient(cfg, clientIP, activePeers(cfg))
	if len(peers) == 0 {
		writeProxyDialFailureHTTP(cfg, w)
		return
	}
	addr := peers[0]
	tried := map[string]bool{addr: true}
	defer releaseUnusedProbes(probes, tried)
	doneInflight := trackPeerInflight(addr)
	defer doneInflight()

	tr, err := getHTTPTransport(scheme, addr, cfg.ProxySSL)
	if err != nil {
		recordPeerFailure(addr, cfg.ProxyUpstream)
		writeProxyDialFailureHTTP(cfg, w)
		return
	}

	target := &url.URL{Scheme: scheme, Host: addr}
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			if cfg.PreserveHost {
				pr.Out.Host = pr.In.Host
			}
			if cfg.ProxyPassPath != "" {
				rewritten := upstreamTarget(pr.In.URL.Path, pathMatchLoc, cfg.ProxyPassPath)
				pathPart, queryPart, hasQ := strings.Cut(rewritten, "?")
				pr.Out.URL.Path = pathPart
				pr.Out.URL.RawPath = ""
				if hasQ {
					pr.Out.URL.RawQuery = queryPart
				}
			}
			applyProxySetHeadersHTTP(cfg, pr.Out, pr.In, clientIP, addr)
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			recordPeerFailure(addr, cfg.ProxyUpstream)
			writeProxyDialFailureHTTP(cfg, rw)
		},
	}
	rp.ServeHTTP(w, r)
}

func buildOutboundHTTPRequest(cfg *listener.ListenCfg, scheme, addr, clientIP string, pathMatchLoc []int, in *http.Request) *http.Request {
	out := in.Clone(in.Context())
	out.RequestURI = ""
	out.URL.Scheme = scheme
	out.URL.Host = addr

	if cfg.ProxyPassPath != "" {
		rewritten := upstreamTarget(in.URL.Path, pathMatchLoc, cfg.ProxyPassPath)
		pathPart, queryPart, hasQ := strings.Cut(rewritten, "?")
		out.URL.Path = pathPart
		out.URL.RawPath = ""
		if hasQ {
			out.URL.RawQuery = queryPart
		}
	}

	// 剥离逐跳头与 Connection 点名头（保护端到端关键头不被剥离）。
	stripHopByHopHTTP(out.Header)

	// 按 trusted_proxies 与 max_hops 维护 X-Forwarded-For 链。
	xff := buildForwardedForHTTP(cfg, in, clientIP)
	if xff != "" {
		out.Header.Set("X-Forwarded-For", xff)
	}

	if cfg.PreserveHost {
		out.Host = in.Host
	} else {
		out.Host = upstreamHost(addr)
	}

	applyProxySetHeadersHTTP(cfg, out, in, clientIP, addr)
	return out
}

func stripHopByHopHTTP(h http.Header) {
	connVals := h.Values("Connection")
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
	for _, v := range connVals {
		for _, token := range strings.Split(v, ",") {
			token = strings.TrimSpace(token)
			if token == "" || isProtectedHeader(token) {
				continue
			}
			h.Del(token)
		}
	}
}

func buildForwardedForHTTP(cfg *listener.ListenCfg, r *http.Request, clientIP string) string {
	remoteIP := stripAddrPort(r.RemoteAddr)
	if remoteIP == "" {
		remoteIP = clientIP
	}
	var existing []string
	if isTrustedPeerHTTP(cfg.TrustedProxies, remoteIP) {
		for _, v := range r.Header.Values("X-Forwarded-For") {
			for _, part := range strings.Split(v, ",") {
				if item := strings.TrimSpace(part); item != "" {
					existing = append(existing, item)
				}
			}
		}
	}
	if cfg.ForwardedForMaxHops > 0 && len(existing) >= cfg.ForwardedForMaxHops {
		return strings.Join(existing, ", ")
	}
	if remoteIP != "" {
		existing = append(existing, remoteIP)
	}
	return strings.Join(existing, ", ")
}

func isTrustedPeerHTTP(prefixes []netip.Prefix, rawIP string) bool {
	if len(prefixes) == 0 || rawIP == "" {
		return false
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func stripAddrPort(addr string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		return ""
	}
	if i := strings.LastIndex(s, ":"); i > 0 && !strings.Contains(s[i+1:], "]") {
		s = s[:i]
	}
	s = strings.Trim(s, "[]")
	if parsed, err := netip.ParseAddr(s); err == nil {
		return parsed.Unmap().String()
	}
	return s
}

func applyProxySetHeadersHTTP(cfg *listener.ListenCfg, out, in *http.Request, clientIP, addr string) {
	if len(cfg.ProxySetHeader) == 0 {
		return
	}
	replacer := strings.NewReplacer(
		"$proxy_add_x_forwarded_for", out.Header.Get("X-Forwarded-For"),
		"$request_method", in.Method,
		"$request_uri", in.URL.RequestURI(),
		"$remote_addr", clientIP,
		"$proxy_host", addr,
		"$host", in.Host,
	)
	for _, item := range cfg.ProxySetHeader {
		val := replacer.Replace(item.HeaderValue)
		if strings.EqualFold(item.HeaderKey, "Host") {
			out.Host = val
			out.Header.Set("Host", val)
			continue
		}
		out.Header.Set(item.HeaderKey, val)
	}
}

func writeUpstreamResponseHTTP(cfg *listener.ListenCfg, pc *ProxyCache, w http.ResponseWriter, r *http.Request, resp *http.Response) {
	// 1. 判定是否需要缓冲入缓存（仅可缓存 GET + 响应大小在 maxSize / maxBody 范围内）。
	canStore := pc != nil &&
		strings.EqualFold(r.Method, http.MethodGet) &&
		!strings.Contains(strings.ToLower(r.Header.Get("Cache-Control")), "no-store") &&
		r.Header.Get("Authorization") == "" &&
		r.Header.Get("Range") == "" &&
		!(resp.StatusCode >= 100 && resp.StatusCode < 200) &&
		resp.StatusCode != http.StatusPartialContent &&
		resp.StatusCode != http.StatusNotModified &&
		!responseDisablesCacheHTTP(resp) &&
		pc.ExpireFor(resp.StatusCode) > 0

	if canStore {
		limit := int64(pc.maxSize)
		if limit <= 0 {
			limit = int64(config.Current().Limit.MaxBodySize)
		}
		if limit <= 0 {
			limit = 16 << 20
		}
		buf, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err == nil && int64(len(buf)) <= limit {
			pc.storeHTTPResponse(r, resp, buf)
			writeBufferedProxyResponseHTTP(cfg, w, r, resp.StatusCode, resp.Header, buf)
			return
		}
		// 超过缓存上限：无缝降级为流式透传，已读前缀 + 剩余流一起写给客户端。
		copyUpstreamHeadersToHTTP(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		if !strings.EqualFold(r.Method, http.MethodHead) {
			if len(buf) > 0 {
				_, _ = w.Write(buf)
			}
			_, _ = io.Copy(w, resp.Body)
		}
		return
	}

	// 2. 不可缓存响应：零缓冲直接流式透传给客户端。
	copyUpstreamHeadersToHTTP(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if !strings.EqualFold(r.Method, http.MethodHead) {
		_, _ = io.Copy(w, resp.Body)
	}
}

func writeBufferedProxyResponseHTTP(cfg *listener.ListenCfg, w http.ResponseWriter, r *http.Request, status int, srcHeaders http.Header, body []byte) {
	copyUpstreamHeadersToHTTP(w.Header(), srcHeaders)
	outBody := body
	if !strings.EqualFold(r.Method, http.MethodHead) && cfg.Zip != config.ZIP_NONE && w.Header().Get("Content-Encoding") == "" {
		ct := w.Header().Get("Content-Type")
		if (cfg.ZipMinLength <= 0 || len(body) >= cfg.ZipMinLength) && !compress.Skip(ct, cfg.ZipSkipTypes) {
			if enc := compress.Wanted(cfg.Zip, r.Header.Get("Accept-Encoding")); enc != "" {
				if compressed, err := compress.CompressReader(bytes.NewReader(body), enc); err == nil {
					outBody = compressed
					w.Header().Set("Content-Encoding", enc)
					w.Header().Add("Vary", "Accept-Encoding")
				}
			}
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(outBody)))
	w.WriteHeader(status)
	if !strings.EqualFold(r.Method, http.MethodHead) && len(outBody) > 0 {
		_, _ = w.Write(outBody)
	}
}

func copyUpstreamHeadersToHTTP(dst, src http.Header) {
	connTokens := map[string]bool{}
	for _, v := range src.Values("Connection") {
		for _, t := range strings.Split(v, ",") {
			if tok := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(t)); tok != "" {
				connTokens[tok] = true
			}
		}
	}
	for k, vals := range src {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if isHopByHopName(ck) || connTokens[ck] || ck == "Server" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	dst.Set("Server", "Fast-Https")
}

func isHopByHopName(canonical string) bool {
	for _, h := range hopByHopHeaders {
		if canonical == h {
			return true
		}
	}
	return false
}

func writeProxyDialFailureHTTP(cfg *listener.ListenCfg, w http.ResponseWriter) {
	if cfg != nil && strings.TrimSpace(cfg.ErrorProxy) != "" {
		if body, err := os.ReadFile(cfg.ErrorProxy); err == nil {
			w.Header().Set("Server", "Fast-Https")
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(body)
			return
		}
	}
	res := response.DefaultBadGateway()
	w.Header().Set("Server", "Fast-Https")
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Content-Length", strconv.Itoa(len(res.Body)))
	w.WriteHeader(http.StatusBadGateway)
	_, _ = w.Write(res.Body)
}

// ---------- 标准库 net/http 缓存读写辅助（复用 modules/cache 与 Vary/304 语义） ----------

func (pc *ProxyCache) cacheKeyHTTP(r *http.Request) string {
	if pc == nil || pc.zone == "" || pc.path == "" || r == nil {
		return ""
	}
	return cache.GetMd5(pc.zone + "|" + r.Host + r.URL.RequestURI())
}

func (pc *ProxyCache) serveHTTP(cfg *listener.ListenCfg, w http.ResponseWriter, r *http.Request) (lookup, hit bool) {
	if !pc.methodAllowed(r.Method) {
		return false, false
	}
	cc := strings.ToLower(r.Header.Get("Cache-Control"))
	if strings.Contains(cc, "no-cache") || strings.Contains(cc, "no-store") ||
		r.Header.Get("Authorization") != "" || r.Header.Get("Range") != "" {
		return false, false
	}
	baseKey := pc.cacheKeyHTTP(r)
	if baseKey == "" {
		return false, false
	}

	entry, ok := cache.GCacheContainer.ReadCache(baseKey)
	if !ok || entry == nil {
		return true, false
	}
	if len(entry.VaryFields) > 0 && !varyMatchesHTTP(r, entry.VaryFields, entry.VaryValues) {
		variantKey := pc.varyCacheKey(baseKey, entry.VaryFields, collectVaryValuesHTTP(r, entry.VaryFields))
		vEntry, vok := cache.GCacheContainer.ReadCache(variantKey)
		if !vok || vEntry == nil || !varyMatchesHTTP(r, vEntry.VaryFields, vEntry.VaryValues) {
			return true, false
		}
		entry = vEntry
	}
	pc.writeCachedEntryToHTTP(cfg, w, r, entry)
	return true, true
}

func (pc *ProxyCache) writeCachedEntryToHTTP(cfg *listener.ListenCfg, w http.ResponseWriter, r *http.Request, entry *cache.CacheEntry) {
	if entry.Status == http.StatusOK && conditionalNotModifiedHTTP(r, entry) {
		w.Header().Set("Server", "Fast-Https")
		for _, name := range []string{"ETag", "Last-Modified", "Cache-Control", "Expires", "Vary"} {
			if val := getHeaderCI(entry.Headers, name); val != "" {
				w.Header().Set(name, val)
			}
		}
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdrs := make(http.Header, len(entry.Headers))
	for k, v := range entry.Headers {
		hdrs.Set(k, v)
	}
	writeBufferedProxyResponseHTTP(cfg, w, r, entry.Status, hdrs, entry.Data)
}

func (pc *ProxyCache) storeHTTPResponse(r *http.Request, resp *http.Response, body []byte) {
	baseKey := pc.cacheKeyHTTP(r)
	if baseKey == "" {
		return
	}
	expire := pc.ExpireFor(resp.StatusCode)
	if expire <= 0 {
		return
	}
	varyFields, uncacheable := parseVaryHeader(resp.Header.Get("Vary"))
	if uncacheable {
		return
	}
	flat := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			flat[k] = strings.Join(vals, ", ")
		}
	}
	varyValues := collectVaryValuesHTTP(r, varyFields)
	entry := cache.CacheEntry{
		FirstLine:  fmt.Sprintf("HTTP/1.1 %d %s", resp.StatusCode, http.StatusText(resp.StatusCode)),
		Status:     resp.StatusCode,
		Headers:    cacheableHeaders(flat),
		Data:       append([]byte(nil), body...),
		VaryFields: varyFields,
		VaryValues: varyValues,
	}
	if len(varyFields) > 0 {
		variantKey := pc.varyCacheKey(baseKey, varyFields, varyValues)
		cache.GCacheContainer.WriteCache(variantKey, expire, pc.maxSize, pc.path, entry)
	}
	cache.GCacheContainer.WriteCache(baseKey, expire, pc.maxSize, pc.path, entry)
}

func responseDisablesCacheHTTP(resp *http.Response) bool {
	if resp == nil {
		return true
	}
	cc := strings.ToLower(resp.Header.Get("Cache-Control"))
	if strings.Contains(cc, "no-store") || strings.Contains(cc, "no-cache") || strings.Contains(cc, "private") {
		return true
	}
	if len(resp.Header.Values("Set-Cookie")) > 0 || strings.TrimSpace(resp.Header.Get("Content-Range")) != "" {
		return true
	}
	if _, uncacheable := parseVaryHeader(resp.Header.Get("Vary")); uncacheable {
		return true
	}
	if strings.TrimSpace(resp.Header.Get("Content-Encoding")) != "" {
		return true
	}
	return false
}

func collectVaryValuesHTTP(r *http.Request, fields []string) map[string]string {
	if len(fields) == 0 {
		return nil
	}
	vals := make(map[string]string, len(fields))
	for _, f := range fields {
		vals[f] = strings.TrimSpace(strings.Join(r.Header.Values(f), ", "))
	}
	return vals
}

func varyMatchesHTTP(r *http.Request, fields []string, stored map[string]string) bool {
	for _, f := range fields {
		if strings.TrimSpace(strings.Join(r.Header.Values(f), ", ")) != stored[f] {
			return false
		}
	}
	return true
}

func conditionalNotModifiedHTTP(r *http.Request, entry *cache.CacheEntry) bool {
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" {
		etag := strings.TrimSpace(getHeaderCI(entry.Headers, "ETag"))
		return etag != "" && matchIfNoneMatch(inm, etag)
	}
	if ims := strings.TrimSpace(r.Header.Get("If-Modified-Since")); ims != "" {
		lastMod := strings.TrimSpace(getHeaderCI(entry.Headers, "Last-Modified"))
		if lastMod == "" {
			return false
		}
		imsT, err1 := http.ParseTime(ims)
		lmT, err2 := http.ParseTime(lastMod)
		return err1 == nil && err2 == nil && !lmT.After(imsT)
	}
	return false
}
