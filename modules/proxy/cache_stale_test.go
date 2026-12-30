package proxy

import (
	"bytes"
	"fast-https/config"
	"fast-https/core"
	"fast-https/modules/cache"
	"fast-https/runtime/listener"
	"fast-https/runtime/request"
	"fast-https/runtime/response"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseStaleDirectives(t *testing.T) {
	swr, sie := parseStaleDirectives(`public, max-age=60, stale-while-revalidate=30, stale-if-error="300"`)
	if swr != 30 || sie != 300 {
		t.Fatalf("got swr=%d sie=%d, want 30, 300", swr, sie)
	}
	swr, sie = parseStaleDirectives(`no-cache, stale-while-revalidate=-5, stale-if-error=abc`)
	if swr != 0 || sie != 0 {
		t.Fatalf("invalid directives should be ignored, got swr=%d sie=%d", swr, sie)
	}
}

func TestIsStaleIfErrorStatus(t *testing.T) {
	for _, code := range []int{500, 502, 503, 504} {
		if !isStaleIfErrorStatus(code) {
			t.Fatalf("%d should trigger stale-if-error", code)
		}
	}
	for _, code := range []int{200, 301, 400, 401, 403, 404, 429} {
		if isStaleIfErrorStatus(code) {
			t.Fatalf("%d must NOT trigger stale-if-error", code)
		}
	}
}

func newTestProxyEvent(host, path string, out *bytes.Buffer) *core.Event {
	req := request.RequestInit(false)
	req.Method = "GET"
	req.Path = path
	req.Protocol = "HTTP/1.1"
	req.Headers["Host"] = host

	ev := &core.Event{}
	ev.RR.Req = req
	ev.RR.Res = response.ResponseInit()
	core.DefaultParseCommandHandler(&listener.ListenCfg{}, ev)
	ev.EventWrite = func(e *core.Event, data []byte) error {
		if out != nil {
			if data == nil {
				out.Write(e.ResponseBytes())
			} else {
				out.Write(data)
			}
		}
		return nil
	}
	return ev
}

func TestStaleWhileRevalidateServesImmediatelyAndDeduplicatesRefresh(t *testing.T) {
	var upstreamHits atomic.Int32
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := upstreamHits.Add(1)
		if n == 1 {
			<-gate
		}
		w.Header().Set("Cache-Control", "max-age=60, stale-while-revalidate=30")
		_, _ = fmt.Fprintf(w, "fresh-v%d", n)
	}))
	defer srv.Close()

	zoneDir := t.TempDir()
	zoneName := "swr_zone_" + t.Name()
	prev := config.Current()
	t.Cleanup(func() { config.Store(prev, map[string]string{}) })
	cfgCopy := *prev
	cfgCopy.Cache = append([]config.CacheZone(nil), prev.Cache...)
	cfgCopy.Cache = append(cfgCopy.Cache, config.CacheZone{
		Name:    zoneName,
		Path:    zoneDir,
		MaxSize: 1 << 20,
		Valid:   []string{"200:60s"},
	})
	config.Store(&cfgCopy, map[string]string{})

	pc := NewProxyCache(cfgCopy.Cache[len(cfgCopy.Cache)-1])
	key := pc.CacheKey(newTestProxyEvent("swr.example", "/item", nil))
	t.Cleanup(func() { cache.GCacheContainer.Index.Remove(key) })

	// 手动注入一条刚过 Expire 但仍在 stale-while-revalidate 窗口内的条目。
	now := int(time.Now().Unix())
	entry := cache.CacheEntry{
		Head: cache.CacheHead{
			Expire:               now - 5,
			Valid:                60,
			StaleWhileRevalidate: now + 60,
			Path:                 zoneDir,
			Md5:                  key,
		},
		FirstLine: "HTTP/1.1 200 OK",
		Status:    200,
		Headers:   map[string]string{"Content-Type": "text/plain"},
		Data:      []byte("stale-v0"),
		Size:      len("stale-v0"),
	}
	node := cache.CacheNode(entry.Head)
	cache.GCacheContainer.Index.Set(&node)
	// 通过写入后直接覆盖索引节点确保热层/盘都有数据：
	cache.GCacheContainer.WriteCacheWithStale(key, 60, 60, 0, 1<<20, zoneDir, entry)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := cache.GCacheContainer.ReadCache(key); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// 把新鲜过期时刻拨回过去，使条目处于 stale-while-revalidate 窗口内。
	if n, ok := cache.GCacheContainer.Index.Get(key); ok {
		staleNode := *n
		staleNode.Expire = now - 5
		staleNode.StaleWhileRevalidate = now + 60
		cache.GCacheContainer.Index.Set(&staleNode)
	}

	lcfg := &listener.ListenCfg{
		Type:       config.PROXY_HTTP,
		ProxyAddr:  strings.TrimPrefix(srv.URL, "http://"),
		ProxyCache: zoneName,
	}

	// 10 个并发请求命中 SWR 窗口：全部立即拿到 stale-v0，且后台最多只触发 1 次上游刷新。
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf bytes.Buffer
			ev := newTestProxyEvent("swr.example", "/item", &buf)
			ProxyEvent(lcfg, ev)
			if !strings.Contains(buf.String(), "stale-v0") {
				t.Errorf("expected stale-v0 response, got %q", buf.String())
			}
		}()
	}
	wg.Wait()

	// 放行后台刷新协程并等待缓存刷新为 fresh-v1。
	close(gate)
	refreshDeadline := time.Now().Add(3 * time.Second)
	refreshed := false
	for time.Now().Before(refreshDeadline) {
		if e, ok := cache.GCacheContainer.ReadCache(key); ok && string(e.Data) == "fresh-v1" {
			refreshed = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !refreshed {
		t.Fatal("background revalidation did not refresh cache entry to fresh-v1")
	}
	if hits := upstreamHits.Load(); hits != 1 {
		t.Fatalf("background revalidation hit upstream %d times, want 1", hits)
	}
}

func TestStaleIfErrorFallbacksOn503ButNotOn404(t *testing.T) {
	var upstreamStatus atomic.Int32
	upstreamStatus.Store(http.StatusServiceUnavailable)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := int(upstreamStatus.Load())
		w.WriteHeader(code)
		_, _ = fmt.Fprintf(w, "upstream-%d", code)
	}))
	defer srv.Close()

	zoneDir := t.TempDir()
	zoneName := "sie_zone_" + t.Name()
	prev := config.Current()
	t.Cleanup(func() { config.Store(prev, map[string]string{}) })
	cfgCopy := *prev
	cfgCopy.Cache = append([]config.CacheZone(nil), prev.Cache...)
	cfgCopy.Cache = append(cfgCopy.Cache, config.CacheZone{
		Name:    zoneName,
		Path:    zoneDir,
		MaxSize: 1 << 20,
		Valid:   []string{"200:60s"},
	})
	config.Store(&cfgCopy, map[string]string{})

	pc := NewProxyCache(cfgCopy.Cache[len(cfgCopy.Cache)-1])
	key := pc.CacheKey(newTestProxyEvent("sie.example", "/doc", nil))
	t.Cleanup(func() { cache.GCacheContainer.Index.Remove(key) })

	entry := cache.CacheEntry{
		FirstLine: "HTTP/1.1 200 OK",
		Status:    200,
		Headers:   map[string]string{"Content-Type": "text/plain"},
		Data:      []byte("stale-backup-body"),
	}
	cache.GCacheContainer.WriteCacheWithStale(key, 60, 0, 300, 1<<20, zoneDir, entry)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := cache.GCacheContainer.ReadCache(key); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// 将条目置为仅在 stale-if-error 窗口内。
	now := int(time.Now().Unix())
	if n, ok := cache.GCacheContainer.Index.Get(key); ok {
		staleNode := *n
		staleNode.Expire = now - 10
		staleNode.StaleWhileRevalidate = 0
		staleNode.StaleIfError = now + 300
		cache.GCacheContainer.Index.Set(&staleNode)
	}

	lcfg := &listener.ListenCfg{
		Type:       config.PROXY_HTTP,
		ProxyAddr:  strings.TrimPrefix(srv.URL, "http://"),
		ProxyCache: zoneName,
	}

	// 1. 上游返回 503 → 应使用陈旧缓存兜底返回 200 + stale-backup-body。
	var buf503 bytes.Buffer
	ProxyEvent(lcfg, newTestProxyEvent("sie.example", "/doc", &buf503))
	if !strings.Contains(buf503.String(), "200 OK") || !strings.Contains(buf503.String(), "stale-backup-body") {
		t.Fatalf("expected stale-if-error fallback on 503, got: %q", buf503.String())
	}

	// 2. 上游返回 404 → 绝不允许用陈旧缓存兜底，必须如实透传 404。
	upstreamStatus.Store(http.StatusNotFound)
	var buf404 bytes.Buffer
	ProxyEvent(lcfg, newTestProxyEvent("sie.example", "/doc", &buf404))
	if !strings.Contains(buf404.String(), "404") || strings.Contains(buf404.String(), "stale-backup-body") {
		t.Fatalf("404 must NOT trigger stale-if-error fallback, got: %q", buf404.String())
	}
}
