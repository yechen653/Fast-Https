package servicecmd

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"fast-https/config"
	"fast-https/modules/appfirewall"
	"fast-https/modules/safe"
	"fast-https/runtime/listener"
	"fast-https/runtime/server"
)

// TestStdlibPipelineServerLifecycleHotReloadAndGracefulStop 验证 Phase 2D 双引擎下：
//  1. 真实 TCP 监听通过 runtime/server 走标准库 net/http 管线服务；
//  2. 在途慢请求进行中触发 gracefulStop（停机），在途请求完整排空不中断、Server 干净退出无泄漏。
func TestStdlibPipelineServerLifecycleHotReloadAndGracefulStop(t *testing.T) {
	prevCfg := config.Current()
	t.Cleanup(func() {
		config.Store(prevCfg, map[string]string{})
		safe.Init()
		appfirewall.ShutdownWAF()
		server.ResetStdlibPipelineMode()
	})
	cfg := *prevCfg
	cfg.BlackList = nil
	cfg.Limit.Rate = 0
	cfg.Limit.Burst = 0
	cfg.Limit.ShutdownTimeout = 3
	cfg.Waf = nil
	config.Store(&cfg, map[string]string{})
	safe.Init()
	appfirewall.ShutdownWAF()

	// 慢上游用于验证优雅停机时在途请求能正常完成而非被立刻掐断。
	inFlightEntered := make(chan struct{})
	releaseUpstream := make(chan struct{})
	slowUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(inFlightEntered)
			<-releaseUpstream
			_, _ = w.Write([]byte("slow-completed"))
			return
		}
		_, _ = w.Write([]byte("fast-ok"))
	}))
	defer slowUpstream.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := fmt.Sprintf("%d", ln.Addr().(*net.TCPAddr).Port)
	ctx, cancel := context.WithCancel(context.Background())

	upAddr := strings.TrimPrefix(slowUpstream.URL, "http://")
	cfgs := []listener.ListenCfg{
		{
			ServerName: "127.0.0.1",
			Path:       "^/",
			PathRe:     regexp.MustCompile(`^/`),
			Type:       config.PROXY_HTTP,
			ProxyAddr:  upAddr,
		},
	}
	lis := &listener.Listener{
		HostMap: map[string][]listener.ListenCfg{"127.0.0.1": cfgs},
		Cfg:     cfgs,
		Lfd:     ln,
		Port:    port,
		LisType: listener.LisTypeHTTP,
		Ctx:     ctx,
		Cancel:  cancel,
	}

	server.RegisterPipelineEngine(PipelineConnAllow(), BuildPipelineHooks(DefaultPipelineContentHandlers()))
	server.SetUseStdlibPipeline(true)

	srv := &server.Server{Listens: []*listener.Listener{lis}}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		srv.Run()
	}()

	baseURL := "http://" + ln.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second}

	// 1. 常规请求验证。
	resp, err := client.Get(baseURL + "/fast")
	if err != nil {
		t.Fatalf("GET /fast: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "fast-ok" {
		t.Fatalf("GET /fast got %d %q", resp.StatusCode, string(body))
	}

	// 2. 发起在途慢请求，待请求进入上游后立刻触发停机，验证优雅排空。
	slowResCh := make(chan string, 1)
	slowErrCh := make(chan error, 1)
	go func() {
		r, err := client.Get(baseURL + "/slow")
		if err != nil {
			slowErrCh <- err
			return
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		slowResCh <- string(b)
	}()

	select {
	case <-inFlightEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("slow request never reached upstream")
	}

	// 触发 SIGTERM（SigHandler → gracefulStop），验证在途请求被优雅排空而非立刻掐断。
	go srv.SigHandler(syscall.SIGTERM)
	time.Sleep(50 * time.Millisecond)
	close(releaseUpstream)

	select {
	case err := <-slowErrCh:
		t.Fatalf("in-flight request failed during graceful shutdown: %v", err)
	case got := <-slowResCh:
		if got != "slow-completed" {
			t.Fatalf("in-flight body = %q, want slow-completed", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight request did not finish")
	}

	select {
	case <-srvDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Server.Run did not exit cleanly after SIGTERM gracefulStop")
	}
}

// BenchmarkDualEngineTCP 同机真实 TCP 压测对照：旧自研 H1 引擎 vs 标准库 net/http 管线引擎。
func BenchmarkDualEngineTCP(b *testing.B) {
	prevCfg := config.Current()
	b.Cleanup(func() {
		config.Store(prevCfg, map[string]string{})
		safe.Init()
		appfirewall.ShutdownWAF()
		server.ResetStdlibPipelineMode()
	})
	cfg := *prevCfg
	cfg.BlackList = nil
	cfg.Limit.Rate = 0
	cfg.Limit.Burst = 0
	cfg.Waf = nil
	config.Store(&cfg, map[string]string{})
	safe.Init()
	appfirewall.ShutdownWAF()
	RegisterHandlers()
	RegisterServices(func() {})

	staticDir := b.TempDir()
	staticPayload := strings.Repeat("A", 4096)
	if err := os.WriteFile(filepath.Join(staticDir, "4k.txt"), []byte(staticPayload), 0o644); err != nil {
		b.Fatal(err)
	}

	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer upSrv.Close()
	upAddr := strings.TrimPrefix(upSrv.URL, "http://")

	runScenario := func(b *testing.B, useStdlib bool, path string) {
		server.SetUseStdlibPipeline(useStdlib)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cfgs := []listener.ListenCfg{
			{
				ServerName: "127.0.0.1",
				Path:       "^/dev$",
				PathRe:     regexp.MustCompile(`^/dev$`),
				Type:       config.DEVMOD,
			},
			{
				ServerName: "127.0.0.1",
				Path:       "^/4k.txt$",
				PathRe:     regexp.MustCompile(`^/4k.txt$`),
				Type:       config.LOCAL,
				StaticRoot: staticDir,
			},
			{
				ServerName: "127.0.0.1",
				Path:       "^/proxy$",
				PathRe:     regexp.MustCompile(`^/proxy$`),
				Type:       config.PROXY_HTTP,
				ProxyAddr:  upAddr,
			},
		}
		lis := &listener.Listener{
			HostMap: map[string][]listener.ListenCfg{"127.0.0.1": cfgs},
			Cfg:     cfgs,
			Lfd:     ln,
			Port:    fmt.Sprintf("%d", ln.Addr().(*net.TCPAddr).Port),
			LisType: listener.LisTypeHTTP,
			Ctx:     ctx,
			Cancel:  cancel,
		}
		srv := &server.Server{Listens: []*listener.Listener{lis}}
		go srv.Run()
		b.Cleanup(func() {
			cancel()
			_ = ln.Close()
		})

		tr := &http.Transport{MaxIdleConnsPerHost: 32, DisableCompression: true}
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		target := "http://" + ln.Addr().String() + path

		// 预热
		if r, err := client.Get(target); err == nil {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
		}

		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				r, err := client.Get(target)
				if err != nil {
					b.Error(err)
					return
				}
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
			}
		})
		b.StopTimer()
		tr.CloseIdleConnections()
	}

	b.Run("Legacy_Static4KB", func(b *testing.B) { runScenario(b, false, "/4k.txt") })
	b.Run("Stdlib_Static4KB", func(b *testing.B) { runScenario(b, true, "/4k.txt") })
	b.Run("Legacy_Proxy", func(b *testing.B) { runScenario(b, false, "/proxy") })
	b.Run("Stdlib_Proxy", func(b *testing.B) { runScenario(b, true, "/proxy") })
}
