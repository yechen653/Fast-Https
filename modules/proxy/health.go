package proxy

import (
	"context"
	"fast-https/config"
	"fast-https/infra/logging"
	"fast-https/infra/timeutil"
	"fast-https/runtime/listener"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultHCInterval           = 10 * time.Second
	defaultHCTimeout            = 2 * time.Second
	defaultHCUnhealthyThreshold = 3
	defaultHCHealthyThreshold   = 2
)

var (
	hcMu     sync.Mutex
	hcCancel context.CancelFunc
	hcWg     sync.WaitGroup
)

// ReconcileUpstreams 在启动与每次 reload 的 AfterListen 阶段调用：
// 先取消上一轮主动健康检查协程，再按最新监听器配置对齐上游池与探测任务，
// 防止单进程 reload 导致探测协程泄漏。
func ReconcileUpstreams() {
	StopHealthChecks()

	lisInfos := listener.SnapshotListeners()
	if len(lisInfos) == 0 {
		lisInfos = listener.GLisinfos
	}

	nextGroups := make(map[string]*UpstreamGroup)
	groupCacheMu.Lock()
	for _, lis := range lisInfos {
		if lis == nil {
			continue
		}
		for i := range lis.Cfgs() {
			cfg := &lis.Cfgs()[i]
			if cfg.Type != config.PROXY_HTTP && cfg.Type != config.PROXY_HTTPS {
				continue
			}
			key := upstreamGroupKey(cfg)
			if existing, ok := groupCache[key]; ok {
				nextGroups[key] = existing
			} else {
				nextGroups[key] = NewUpstreamGroup(cfg)
			}
		}
	}
	groupCache = nextGroups
	groupCacheMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	started := false
	for _, g := range nextGroups {
		if g.HealthCheck == nil || strings.TrimSpace(g.HealthCheck.Path) == "" {
			continue
		}
		started = true
		for _, node := range g.Nodes {
			hcWg.Add(1)
			go runActiveHealthCheck(ctx, node, g.HealthCheck)
		}
	}
	if started {
		hcMu.Lock()
		hcCancel = cancel
		hcMu.Unlock()
	} else {
		cancel()
	}
}

// StopHealthChecks 停止所有主动健康检查协程并等待退出（AfterStop 与 reload 前调用）。
func StopHealthChecks() {
	hcMu.Lock()
	cancel := hcCancel
	hcCancel = nil
	hcMu.Unlock()
	if cancel != nil {
		cancel()
		hcWg.Wait()
	}
}

func runActiveHealthCheck(ctx context.Context, node *Upstream, hc *config.HealthCheckConfig) {
	defer hcWg.Done()

	interval := defaultHCInterval
	if secs := timeutil.ParseTime(strings.TrimSpace(hc.Interval)); secs > 0 {
		interval = time.Duration(secs) * time.Second
	}
	timeout := defaultHCTimeout
	if secs := timeutil.ParseTime(strings.TrimSpace(hc.Timeout)); secs > 0 {
		timeout = time.Duration(secs) * time.Second
	}
	unhealthyThreshold := hc.UnhealthyThreshold
	if unhealthyThreshold <= 0 {
		unhealthyThreshold = defaultHCUnhealthyThreshold
	}
	healthyThreshold := hc.HealthyThreshold
	if healthyThreshold <= 0 {
		healthyThreshold = defaultHCHealthyThreshold
	}
	path := strings.TrimSpace(hc.Path)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	consecFail := 0
	consecOK := 0
	probe := func() {
		ok := probeUpstreamOnce(ctx, node, path, timeout)
		if ok {
			consecFail = 0
			consecOK++
			if node.activeUnhealthy.Load() && consecOK >= healthyThreshold {
				node.activeUnhealthy.Store(false)
				node.MarkSuccess(false)
				logging.ConsoleLog.Info().Msgf("proxy health check: upstream %s recovered", node.Addr)
			}
		} else {
			consecOK = 0
			consecFail++
			if !node.activeUnhealthy.Load() && consecFail >= unhealthyThreshold {
				node.activeUnhealthy.Store(true)
				logging.ConsoleLog.Warn().Msgf("proxy health check: upstream %s marked unhealthy", node.Addr)
			}
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			probe()
		}
	}
}

// probeUpstreamOnce 向单个上游节点发起一次 GET 探活请求，2xx/3xx 视为健康。
func probeUpstreamOnce(ctx context.Context, node *Upstream, path string, timeout time.Duration) bool {
	scheme := "http"
	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
	}
	if node.ProxyType == int(config.PROXY_HTTPS) {
		scheme = "https"
		tlsCfg, err := buildUpstreamTLSConfig(node.Addr, node.SSL)
		if err != nil {
			return false
		}
		transport.TLSClientConfig = tlsCfg
	}
	defer transport.CloseIdleConnections()

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, fmt.Sprintf("%s://%s%s", scheme, node.Addr, path), nil)
	if err != nil {
		return false
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}
