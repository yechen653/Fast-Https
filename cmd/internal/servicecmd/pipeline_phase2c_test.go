package servicecmd

import (
	"bufio"
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fast-https/config"
	"fast-https/modules/appfirewall"
	"fast-https/modules/cache"
	"fast-https/modules/safe"
	"fast-https/runtime/listener"
	"fast-https/runtime/pipeline"
)

func TestPipelinePhase2CProxyFailoverHTTPSCacheVaryAndWebSocket(t *testing.T) {
	zoneDir := t.TempDir()
	zoneName := "p2c_zone"

	prevCfg := config.Current()
	t.Cleanup(func() {
		config.Store(prevCfg, map[string]string{})
		safe.Init()
		appfirewall.ShutdownWAF()
	})
	cfg := *prevCfg
	cfg.BlackList = nil
	cfg.Limit.Rate = 0
	cfg.Limit.Burst = 0
	cfg.Waf = nil
	cfg.Cache = append([]config.CacheZone(nil), prevCfg.Cache...)
	cfg.Cache = append(cfg.Cache, config.CacheZone{
		Name:    zoneName,
		Path:    zoneDir,
		MaxSize: 1 << 20,
		Valid:   []string{"200:60s"},
	})
	config.Store(&cfg, map[string]string{})
	safe.Init()
	appfirewall.ShutdownWAF()

	// 1. 普通 HTTP 上游：验证 URI 前缀重写、X-Forwarded-For、proxy_set_header、缓存 Vary 与 304。
	var apiHits atomic.Int32
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := apiHits.Add(1)
		lang := r.Header.Get("Accept-Language")
		w.Header().Set("Vary", "Accept-Language")
		w.Header().Set("ETag", `"v1-`+lang+`"`)
		w.Header().Set("X-Upstream-Path", r.URL.Path)
		w.Header().Set("X-Upstream-Custom", r.Header.Get("X-Custom-Tag"))
		w.Header().Set("X-Upstream-XFF", r.Header.Get("X-Forwarded-For"))
		_, _ = fmt.Fprintf(w, "hit=%d;lang=%s", n, lang)
	}))
	defer apiSrv.Close()

	// 2. HTTPS 上游：导出其自签 CA 验证 ProxySSL.CA 严格校验。
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("https-upstream-ok"))
	}))
	defer tlsSrv.Close()
	caPath := filepath.Join(t.TempDir(), "upstream-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. 原始 WebSocket 101 握手回显上游。
	wsUpstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wsUpstream.Close()
	go func() {
		conn, err := wsUpstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err == nil {
			_, _ = conn.Write(buf)
		}
	}()

	apiAddr := strings.TrimPrefix(apiSrv.URL, "http://")
	tlsAddr := strings.TrimPrefix(tlsSrv.URL, "https://")

	cfgs := []listener.ListenCfg{
		{
			ServerName:    "proxy.example",
			Path:          "^/api",
			PathRe:        regexp.MustCompile(`^/api`),
			Type:          config.PROXY_HTTP,
			ProxyPeers:    []string{"127.0.0.1:1", apiAddr}, // 第一个节点不可达，验证自动故障转移到 apiAddr
			ProxyPassPath: "/v2",
			ProxyCache:    zoneName,
			ProxySetHeader: []config.Header{
				{HeaderKey: "X-Custom-Tag", HeaderValue: "from-$host"},
			},
			ProxyUpstream: config.ProxyUpstream{
				Policy:   "weighted_rr",
				Weights:  []int{1, 1},
				MaxFails: 1,
			},
		},
		{
			ServerName: "proxy.example",
			Path:       "^/secure$",
			PathRe:     regexp.MustCompile(`^/secure$`),
			Type:       config.PROXY_HTTPS,
			ProxyAddr:  tlsAddr,
			ProxySSL: config.ProxySSL{
				CA: caPath,
			},
		},
		{
			ServerName: "proxy.example",
			Path:       "^/ws$",
			PathRe:     regexp.MustCompile(`^/ws$`),
			Type:       config.PROXY_HTTP,
			ProxyAddr:  wsUpstream.Addr().String(),
		},
	}
	lis := &listener.Listener{
		HostMap: map[string][]listener.ListenCfg{"proxy.example": cfgs},
		Cfg:     cfgs,
	}
	p := pipeline.New(lis, BuildPipelineHooks(DefaultPipelineContentHandlers()))

	// 场景 A：故障转移 + URI 改写 + 自定义头 + XFF + 缓存写入。
	req1 := httptest.NewRequest(http.MethodGet, "http://proxy.example/api/users", nil)
	req1.RemoteAddr = "198.51.100.7:40001"
	req1.Header.Set("Accept-Language", "zh-CN")
	rec1 := httptest.NewRecorder()
	p.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK || rec1.Body.String() != "hit=1;lang=zh-CN" {
		t.Fatalf("first proxy req got code=%d body=%q", rec1.Code, rec1.Body.String())
	}
	if rec1.Header().Get("X-Upstream-Path") != "/v2/users" || rec1.Header().Get("X-Upstream-Custom") != "from-proxy.example" {
		t.Fatalf("rewrite/header mismatch: path=%q custom=%q", rec1.Header().Get("X-Upstream-Path"), rec1.Header().Get("X-Upstream-Custom"))
	}
	if !strings.Contains(rec1.Header().Get("X-Upstream-XFF"), "198.51.100.7") {
		t.Fatalf("XFF missing client IP: %q", rec1.Header().Get("X-Upstream-XFF"))
	}

	// 等待异步落盘进入索引。
	key := cache.GetMd5(zoneName + "|proxy.example/api/users")
	t.Cleanup(func() { cache.GCacheContainer.Index.Remove(key) })
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := cache.GCacheContainer.ReadCache(key); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 场景 B：相同 Vary 命中缓存（不增上游计数）+ If-None-Match 304。
	reqHit := httptest.NewRequest(http.MethodGet, "http://proxy.example/api/users", nil)
	reqHit.Header.Set("Accept-Language", "zh-CN")
	recHit := httptest.NewRecorder()
	p.ServeHTTP(recHit, reqHit)
	if recHit.Code != http.StatusOK || recHit.Body.String() != "hit=1;lang=zh-CN" || apiHits.Load() != 1 {
		t.Fatalf("cache hit failed: code=%d body=%q hits=%d", recHit.Code, recHit.Body.String(), apiHits.Load())
	}

	req304 := httptest.NewRequest(http.MethodGet, "http://proxy.example/api/users", nil)
	req304.Header.Set("Accept-Language", "zh-CN")
	req304.Header.Set("If-None-Match", `"v1-zh-CN"`)
	rec304 := httptest.NewRecorder()
	p.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("cached 304 got code=%d, want 304", rec304.Code)
	}

	// 场景 C：不同 Vary（en-US）必须回源，不得串回 zh-CN 缓存。
	reqEN := httptest.NewRequest(http.MethodGet, "http://proxy.example/api/users", nil)
	reqEN.Header.Set("Accept-Language", "en-US")
	recEN := httptest.NewRecorder()
	p.ServeHTTP(recEN, reqEN)
	if recEN.Code != http.StatusOK || recEN.Body.String() != "hit=2;lang=en-US" {
		t.Fatalf("Vary miss failed: code=%d body=%q", recEN.Code, recEN.Body.String())
	}

	// 场景 D：HTTPS 上游自定义 CA 校验成功。
	recTLS := httptest.NewRecorder()
	p.ServeHTTP(recTLS, httptest.NewRequest(http.MethodGet, "http://proxy.example/secure", nil))
	if recTLS.Code != http.StatusOK || recTLS.Body.String() != "https-upstream-ok" {
		t.Fatalf("HTTPS upstream with custom CA failed: code=%d body=%q", recTLS.Code, recTLS.Body.String())
	}

	// 场景 E：真实 TCP http.Server 下 WebSocket 101 升级双向通信。
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := pipeline.NewHTTPServer(p, pipeline.ServerOptions{BaseContext: ctx})
	srvDone := make(chan error, 1)
	go func() { srvDone <- pipeline.ServeWithContext(ctx, srv, rawLn) }()
	t.Cleanup(func() {
		cancel()
		<-srvDone
	})

	conn, err := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("GET /ws HTTP/1.1\r\nHost: proxy.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"))
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 Switching Protocols, got %q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	_, _ = conn.Write([]byte("ping"))
	echo := make([]byte, 4)
	if _, err := io.ReadFull(br, echo); err != nil || string(echo) != "ping" {
		t.Fatalf("websocket echo got %q err=%v", string(echo), err)
	}
}
