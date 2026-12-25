package proxy

import (
	"context"
	"fast-https/config"
	"fast-https/core"
	"fast-https/runtime/listener"
	"fast-https/runtime/request"
	"fast-https/runtime/response"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSelectors(t *testing.T) {
	now := time.Now()
	makeNodes := func(weights ...int) []*Upstream {
		out := make([]*Upstream, len(weights))
		for i, w := range weights {
			out[i] = NewUpstream(config.UpstreamTarget{
				Addr:      "10.0.0." + string(rune('1'+i)) + ":8080",
				ProxyType: config.PROXY_HTTP,
				Weight:    w,
			}, config.ProxySSL{})
		}
		return out
	}

	t.Run("round_robin distributes evenly", func(t *testing.T) {
		nodes := makeNodes(1, 1, 1)
		sel := newSelector("round_robin", nodes)
		counts := map[int]int{}
		for i := 0; i < 9; i++ {
			idx, _, _ := sel.Select(nodes, "1.2.3.4", nil, now)
			counts[idx]++
		}
		if counts[0] != 3 || counts[1] != 3 || counts[2] != 3 {
			t.Fatalf("round_robin counts = %v, want 3/3/3", counts)
		}
	})

	t.Run("weighted_rr follows smooth weights 3:1", func(t *testing.T) {
		nodes := makeNodes(3, 1)
		sel := newSelector("weighted_rr", nodes)
		counts := map[int]int{}
		for i := 0; i < 8; i++ {
			idx, _, _ := sel.Select(nodes, "1.2.3.4", nil, now)
			counts[idx]++
		}
		if counts[0] != 6 || counts[1] != 2 {
			t.Fatalf("weighted_rr counts = %v, want 6/2", counts)
		}
	})

	t.Run("least_conn picks lowest activeConns", func(t *testing.T) {
		nodes := makeNodes(1, 1)
		nodes[0].activeConns.Store(5)
		nodes[1].activeConns.Store(1)
		sel := newSelector("least_conn", nodes)
		idx, _, _ := sel.Select(nodes, "1.2.3.4", nil, now)
		if idx != 1 {
			t.Fatalf("least_conn picked %d, want 1", idx)
		}
	})

	t.Run("ip_hash sticks same client to same node", func(t *testing.T) {
		nodes := makeNodes(1, 1, 1)
		sel := newSelector("ip_hash", nodes)
		first, _, _ := sel.Select(nodes, "203.0.113.10", nil, now)
		for i := 0; i < 5; i++ {
			idx, _, _ := sel.Select(nodes, "203.0.113.10", nil, now)
			if idx != first {
				t.Fatalf("ip_hash drifted from %d to %d", first, idx)
			}
		}
	})

	t.Run("all unhealthy falls back to avoid total blackout", func(t *testing.T) {
		nodes := makeNodes(1, 1)
		nodes[0].activeUnhealthy.Store(true)
		nodes[1].activeUnhealthy.Store(true)
		sel := newSelector("round_robin", nodes)
		idx, node, _ := sel.Select(nodes, "1.2.3.4", nil, now)
		if idx < 0 || node == nil {
			t.Fatal("expected fallback node when all nodes are unhealthy")
		}
	})
}

func TestPassiveHealthCheckHalfOpenSingleProbe(t *testing.T) {
	u := NewUpstream(config.UpstreamTarget{Addr: "127.0.0.1:9999", ProxyType: config.PROXY_HTTP}, config.ProxySSL{})
	t0 := time.Now()

	// 连续失败 2 次达到 maxFails=2 后进入 30s 冷却期。
	u.MarkFail(2, 30*time.Second, false, t0)
	if !u.IsHealthy(t0) {
		t.Fatal("1st failure should not eject node with maxFails=2")
	}
	u.MarkFail(2, 30*time.Second, false, t0)
	if ok, _ := u.TryAcquire(t0.Add(10 * time.Second)); ok {
		t.Fatal("node should be unavailable during cooldown")
	}

	// 冷却到期后：仅允许 1 个请求通过 CAS 抢到半开探活票，其余并发绕开。
	tAfter := t0.Add(31 * time.Second)
	ok1, probe1 := u.TryAcquire(tAfter)
	ok2, probe2 := u.TryAcquire(tAfter)
	if !ok1 || !probe1 {
		t.Fatalf("first request after cooldown should win half-open probe, got (%v,%v)", ok1, probe1)
	}
	if ok2 || probe2 {
		t.Fatalf("second concurrent request must not stampede half-open node, got (%v,%v)", ok2, probe2)
	}

	// 探活失败：重新进入冷却并释放探活标志。
	u.MarkFail(2, 30*time.Second, true, tAfter)
	if ok, _ := u.TryAcquire(tAfter.Add(5 * time.Second)); ok {
		t.Fatal("failed probe must re-enter cooldown")
	}

	// 下一次冷却到期后探活成功：恢复全量可用。
	tNext := tAfter.Add(31 * time.Second)
	ok3, probe3 := u.TryAcquire(tNext)
	if !ok3 || !probe3 {
		t.Fatalf("expected second half-open probe after re-cooldown, got (%v,%v)", ok3, probe3)
	}
	u.MarkSuccess(true)
	if okA, pA := u.TryAcquire(tNext); !okA || pA {
		t.Fatalf("after MarkSuccess node must be fully healthy, got (%v,%v)", okA, pA)
	}
}

func TestActiveHealthCheckProbeAndRecovery(t *testing.T) {
	var healthy atomic.Bool
	healthy.Store(false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if healthy.Load() {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	node := NewUpstream(config.UpstreamTarget{Addr: addr, ProxyType: config.PROXY_HTTP}, config.ProxySSL{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 先验证单次探活与状态切换逻辑。
	if probeUpstreamOnce(ctx, node, "/health", time.Second) {
		t.Fatal("expected unhealthy probe to return false")
	}
	healthy.Store(true)
	if !probeUpstreamOnce(ctx, node, "/health", time.Second) {
		t.Fatal("expected healthy probe to return true")
	}
}

func TestMultiUpstreamFailoverAndIdempotency(t *testing.T) {
	var goodHits atomic.Int32
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		goodHits.Add(1)
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("good"))
	}))
	defer goodSrv.Close()
	goodAddr := strings.TrimPrefix(goodSrv.URL, "http://")

	// 拿一个未监听的本机端口模拟“建连直接 Connection Refused”。
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	makeReqEvent := func(rawReq string) (*core.Event, *string) {
		c, s := net.Pipe()
		go func() { _ = c.Close() }()
		ev := core.NewEvent(&listener.Listener{Port: "80"}, s)
		ev.RR.Req = request.RequestInit(false)
		ev.RR.Req.ParseHeader([]byte(rawReq))
		_ = ev.RR.Req.ParseBody([]byte(rawReq))
		ev.RR.Res = response.ResponseInit()
		var out string
		ev.EventWrite = func(e *core.Event, _ []byte) error {
			out = e.RR.Res.FirstLine + "\r\n" + string(e.RR.Res.Body)
			return nil
		}
		return ev, &out
	}

	t.Run("dial failure retries next upstream even for POST", func(t *testing.T) {
		cfg := &listener.ListenCfg{
			ServerName: "failover-dial.local:80",
			Path:       "/pay",
			Type:       config.PROXY_HTTP,
			ProxyAddr:  deadAddr,
			ProxyUpstreams: []config.UpstreamTarget{
				{Addr: deadAddr, ProxyType: config.PROXY_HTTP, Weight: 1},
				{Addr: goodAddr, ProxyType: config.PROXY_HTTP, Weight: 1},
			},
			ProxyUpstream: config.ProxyUpstreamConfig{
				Policy: "round_robin",
				Retry:  1,
			},
		}
		ev, out := makeReqEvent("POST /pay HTTP/1.1\r\nHost: failover-dial.local\r\nContent-Length: 2\r\n\r\n{}")
		ProxyEvent(cfg, ev)
		if !strings.Contains(*out, "200 OK") || !strings.Contains(*out, "good") {
			t.Fatalf("expected POST to failover on dial refusal, got: %q", *out)
		}
	})

	t.Run("read failure after send does NOT retry non-idempotent POST", func(t *testing.T) {
		// 模拟收到请求后直接断开不回响应的上游节点（不确定是否已执行业务）。
		dropLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer dropLn.Close()
		var dropHits atomic.Int32
		go func() {
			for {
				conn, err := dropLn.Accept()
				if err != nil {
					return
				}
				dropHits.Add(1)
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_ = conn.Close()
			}
		}()

		beforeGood := goodHits.Load()
		cfg := &listener.ListenCfg{
			ServerName: "failover-post-read.local:80",
			Path:       "/charge",
			Type:       config.PROXY_HTTP,
			ProxyAddr:  dropLn.Addr().String(),
			ProxyUpstreams: []config.UpstreamTarget{
				{Addr: dropLn.Addr().String(), ProxyType: config.PROXY_HTTP, Weight: 1},
				{Addr: goodAddr, ProxyType: config.PROXY_HTTP, Weight: 1},
			},
			ProxyUpstream: config.ProxyUpstreamConfig{
				Policy: "round_robin",
				Retry:  1,
			},
		}
		ev, out := makeReqEvent("POST /charge HTTP/1.1\r\nHost: failover-post-read.local\r\nContent-Length: 2\r\n\r\n{}")
		ProxyEvent(cfg, ev)
		if strings.Contains(*out, "200 OK") {
			t.Fatalf("non-idempotent POST must not retry after send/read failure, got: %q", *out)
		}
		if goodHits.Load() != beforeGood {
			t.Fatalf("good upstream was hit %d times on non-idempotent POST retry, want 0", goodHits.Load()-beforeGood)
		}
		if dropHits.Load() != 1 {
			t.Fatalf("expected drop upstream to be hit once, got %d", dropHits.Load())
		}
	})

	t.Run("read failure retries idempotent GET to healthy upstream", func(t *testing.T) {
		dropLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer dropLn.Close()
		go func() {
			for {
				conn, err := dropLn.Accept()
				if err != nil {
					return
				}
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_ = conn.Close()
			}
		}()

		cfg := &listener.ListenCfg{
			ServerName: "failover-get-read.local:80",
			Path:       "/items",
			Type:       config.PROXY_HTTP,
			ProxyAddr:  dropLn.Addr().String(),
			ProxyUpstreams: []config.UpstreamTarget{
				{Addr: dropLn.Addr().String(), ProxyType: config.PROXY_HTTP, Weight: 1},
				{Addr: goodAddr, ProxyType: config.PROXY_HTTP, Weight: 1},
			},
			ProxyUpstream: config.ProxyUpstreamConfig{
				Policy: "round_robin",
				Retry:  1,
			},
		}
		ev, out := makeReqEvent("GET /items HTTP/1.1\r\nHost: failover-get-read.local\r\nConnection: close\r\n\r\n")
		ProxyEvent(cfg, ev)
		if !strings.Contains(*out, "200 OK") || !strings.Contains(*out, "good") {
			t.Fatalf("idempotent GET should failover to good upstream, got: %q", *out)
		}
	})
}
