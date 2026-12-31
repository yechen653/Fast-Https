package pipeline

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fast-https/config"
	"fast-https/runtime/listener"
)

// spyReaderFromWriter 用于验证 StatusWriter.ReadFrom 会直接命中底层 io.ReaderFrom（保留 sendfile 零拷贝）。
type spyReaderFromWriter struct {
	*httptest.ResponseRecorder
	readFromCalled bool
	flushed        bool
	hijacked       bool
}

func (s *spyReaderFromWriter) ReadFrom(r io.Reader) (int64, error) {
	s.readFromCalled = true
	return io.Copy(s.ResponseRecorder, r)
}

func (s *spyReaderFromWriter) Flush() {
	s.flushed = true
}

func (s *spyReaderFromWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	s.hijacked = true
	return nil, nil, nil
}

func TestStatusWriterPreservesSendfileUnwrapAndHijack(t *testing.T) {
	inner := &spyReaderFromWriter{ResponseRecorder: httptest.NewRecorder()}
	sw := acquireStatusWriter(inner)
	defer releaseStatusWriter(sw)

	// 1. 对未实现 io.WriterTo 的 reader（如 *os.File），io.Copy 应命中 StatusWriter.ReadFrom
	// 并转发给底层 io.ReaderFrom（sendfile 零拷贝路径），同时准确统计字节数。
	fileLike := struct{ io.Reader }{strings.NewReader("zero-copy-payload")}
	n, err := io.Copy(sw, fileLike)
	if err != nil {
		t.Fatalf("io.Copy failed: %v", err)
	}
	if !inner.readFromCalled {
		t.Fatal("expected underlying io.ReaderFrom (sendfile fast path) to be invoked")
	}
	if n != int64(len("zero-copy-payload")) || sw.Written() != n || sw.Status() != http.StatusOK {
		t.Fatalf("got n=%d written=%d status=%d", n, sw.Written(), sw.Status())
	}

	// 2. http.NewResponseController 应通过 Unwrap() 穿透调用 Flush。
	rc := http.NewResponseController(sw)
	if err := rc.Flush(); err != nil {
		t.Fatalf("ResponseController.Flush failed: %v", err)
	}
	if !inner.flushed {
		t.Fatal("expected ResponseController.Flush to reach inner Flusher via Unwrap")
	}

	// 3. Hijack 应穿透转发到底层 Hijacker。
	if _, _, err := sw.Hijack(); err != nil || !inner.hijacked {
		t.Fatalf("Hijack failed: err=%v hijacked=%v", err, inner.hijacked)
	}
}

func newTestListener(host string, cfgs []listener.ListenCfg) *listener.Listener {
	l := &listener.Listener{
		HostMap: map[string][]listener.ListenCfg{host: cfgs},
		Cfg:     cfgs,
	}
	// 利用 Listener 已导出的 Hosts() 需要 snapshots：通过构造一个临时发布。
	// 注意：Listener.Hosts() 在 snapshot 为 nil 时会回退读取 l.HostMap。
	return l
}

func TestPipelineFixedPhaseOrderAndInternalRewriteSecurityRecheck(t *testing.T) {
	cfgs := []listener.ListenCfg{
		{
			ServerName:  "app.example",
			Path:        "^/old$",
			PathRe:      regexp.MustCompile(`^/old$`),
			Type:        config.REWRITE,
			ReWrite:     "/admin?from=old",
			ReWriteMode: "internal",
		},
		{
			ServerName:   "app.example",
			Path:         "^/admin",
			PathRe:       regexp.MustCompile(`^/admin`),
			Type:         config.LOCAL,
			AllowMethods: []string{"GET"},
		},
	}
	lis := newTestListener("app.example", cfgs)

	var phases []string
	var authCheckedOn string
	var wafCheckedOn string
	var accessLogStatus int
	var accessLogBytes int64

	p := New(lis, Hooks{
		CheckRequestFilter: func(r *http.Request, clientIP string, w http.ResponseWriter) bool {
			phases = append(phases, "POST_READ")
			return true
		},
		HandleACME: func(w http.ResponseWriter, r *http.Request) bool {
			phases = append(phases, "ACME")
			return false
		},
		CheckLocationLimit: func(cfg *listener.ListenCfg, r *http.Request, clientIP string, w http.ResponseWriter) bool {
			phases = append(phases, "PREACCESS_LIMIT")
			return true
		},
		CheckAuth: func(cfg *listener.ListenCfg, r *http.Request, w http.ResponseWriter) bool {
			phases = append(phases, "ACCESS_AUTH")
			authCheckedOn = r.URL.Path
			return true
		},
		CheckWAF: func(cfg *listener.ListenCfg, r *http.Request, clientIP string, w http.ResponseWriter) bool {
			phases = append(phases, "ACCESS_WAF")
			wafCheckedOn = r.URL.Path
			return true
		},
		ContentHandlers: map[uint16]ContentHandler{
			config.LOCAL: func(cfg *listener.ListenCfg, st *RequestState, w http.ResponseWriter, r *http.Request) {
				phases = append(phases, "CONTENT")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("admin-ok:" + r.URL.RawQuery))
			},
		},
		OnAccessLog: func(st *RequestState, status int, written int64, dur time.Duration, r *http.Request) {
			phases = append(phases, "LOG")
			accessLogStatus = status
			accessLogBytes = written
		},
	})

	req := httptest.NewRequest(http.MethodGet, "http://app.example/old", nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Body.String() != "admin-ok:from=old" {
		t.Fatalf("unexpected response: code=%d body=%q", rec.Code, rec.Body.String())
	}
	if authCheckedOn != "/admin" || wafCheckedOn != "/admin" {
		t.Fatalf("internal rewrite must re-run Auth & WAF on /admin, got auth=%q waf=%q", authCheckedOn, wafCheckedOn)
	}
	wantOrder := "POST_READ,ACME,PREACCESS_LIMIT,ACCESS_AUTH,ACCESS_WAF,CONTENT,LOG"
	if got := strings.Join(phases, ","); got != wantOrder {
		t.Fatalf("phase order = %s, want %s", got, wantOrder)
	}
	if accessLogStatus != http.StatusOK || accessLogBytes != int64(len("admin-ok:from=old")) {
		t.Fatalf("access log got status=%d bytes=%d", accessLogStatus, accessLogBytes)
	}
}

func TestPipelineInternalRewriteLoopLimitReturns500(t *testing.T) {
	cfgs := []listener.ListenCfg{
		{
			ServerName:  "loop.example",
			Path:        "^/loop$",
			PathRe:      regexp.MustCompile(`^/loop$`),
			Type:        config.REWRITE,
			ReWrite:     "/loop",
			ReWriteMode: "internal",
		},
	}
	p := New(newTestListener("loop.example", cfgs), Hooks{})
	req := httptest.NewRequest(http.MethodGet, "http://loop.example/loop", nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on rewrite loop, got %d", rec.Code)
	}
}

func TestPipelineAllowMethodsAndPanicRecovery(t *testing.T) {
	cfgs := []listener.ListenCfg{
		{
			ServerName:   "sec.example",
			Path:         "^/only-get$",
			PathRe:       regexp.MustCompile(`^/only-get$`),
			Type:         config.LOCAL,
			AllowMethods: []string{"GET", "HEAD"},
		},
		{
			ServerName: "sec.example",
			Path:       "^/panic$",
			PathRe:     regexp.MustCompile(`^/panic$`),
			Type:       config.DEVMOD,
		},
	}
	var loggedStatus int
	p := New(newTestListener("sec.example", cfgs), Hooks{
		ContentHandlers: map[uint16]ContentHandler{
			config.DEVMOD: func(cfg *listener.ListenCfg, st *RequestState, w http.ResponseWriter, r *http.Request) {
				panic("simulated handler panic")
			},
		},
		OnAccessLog: func(st *RequestState, status int, written int64, dur time.Duration, r *http.Request) {
			loggedStatus = status
		},
	})

	// 1. POST 到仅允许 GET/HEAD 的路由应返回 405 + Allow 头。
	req405 := httptest.NewRequest(http.MethodPost, "http://sec.example/only-get", nil)
	rec405 := httptest.NewRecorder()
	p.ServeHTTP(rec405, req405)
	if rec405.Code != http.StatusMethodNotAllowed || rec405.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("got code=%d Allow=%q", rec405.Code, rec405.Header().Get("Allow"))
	}

	// 2. Handler panic 必须被 Phase 1 恢复并返回 500 且照常写访问日志。
	reqPanic := httptest.NewRequest(http.MethodGet, "http://sec.example/panic", nil)
	recPanic := httptest.NewRecorder()
	p.ServeHTTP(recPanic, reqPanic)
	if recPanic.Code != http.StatusInternalServerError || loggedStatus != http.StatusInternalServerError {
		t.Fatalf("panic recovery got code=%d logged=%d", recPanic.Code, loggedStatus)
	}
}

func TestResolveClientIPRightToLeftPeeling(t *testing.T) {
	prev := config.Current()
	t.Cleanup(func() { config.Store(prev, map[string]string{}) })
	cfg := *prev
	cfg.Proxy.RealIPHeader = "X-Forwarded-For"
	cfg.Proxy.RealIPPrefixes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	config.Store(&cfg, map[string]string{})

	// 攻击者伪造最左侧 1.1.1.1，真实客户端为 203.0.113.9，经过可信代理 10.0.0.2 -> 10.0.0.1。
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "10.0.0.1:54321"
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.9, 10.0.0.2")

	if got := ResolveClientIP(req); got != "203.0.113.9" {
		t.Fatalf("ResolveClientIP = %q, want 203.0.113.9", got)
	}
}

func TestConnFilterListenerAndHTTPServerEndToEnd(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	var allowAll atomic.Bool
	var handlerHits atomic.Int32
	filteredLn := NewConnFilterListener(rawLn, func(conn net.Conn) bool {
		return allowAll.Load()
	})

	cfgs := []listener.ListenCfg{
		{
			ServerName: "127.0.0.1",
			Path:       "^/",
			PathRe:     regexp.MustCompile(`^/`),
			Type:       config.LOCAL,
		},
	}
	p := New(newTestListener("127.0.0.1", cfgs), Hooks{
		ContentHandlers: map[uint16]ContentHandler{
			config.LOCAL: func(cfg *listener.ListenCfg, st *RequestState, w http.ResponseWriter, r *http.Request) {
				handlerHits.Add(1)
				_, _ = io.Copy(w, bytes.NewReader([]byte("hello-stdlib-pipeline")))
			},
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	srv := NewHTTPServer(p, ServerOptions{EnableHTTP2: true, BaseContext: ctx})

	done := make(chan error, 1)
	go func() {
		done <- ServeWithContext(ctx, srv, filteredLn)
	}()

	client := &http.Client{Timeout: 2 * time.Second}
	url := "http://" + rawLn.Addr().String() + "/ping"

	// 1. 连接级过滤拒绝时，连接在 Accept 阶段即被关闭，handler 绝不被调用。
	allowAll.Store(false)
	if _, err := client.Get(url); err == nil {
		t.Fatal("expected connection error when ConnFilterListener rejects")
	}
	if handlerHits.Load() != 0 {
		t.Fatalf("handlerHits = %d, want 0 when rejected at ConnFilterListener", handlerHits.Load())
	}

	// 2. 放行后，通过标准库 http.Server 正常完成请求并可优雅关闭。
	allowAll.Store(true)
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET failed after allowing: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello-stdlib-pipeline" {
		t.Fatalf("got status=%d body=%q", resp.StatusCode, string(body))
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeWithContext returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeWithContext did not exit cleanly after context cancel")
	}
}
