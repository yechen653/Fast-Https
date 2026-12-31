package servicecmd

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"fast-https/config"
	"fast-https/modules/appfirewall"
	"fast-https/modules/safe"
	"fast-https/runtime/listener"
	"fast-https/runtime/pipeline"
)

type spySendfileRecorder struct {
	*httptest.ResponseRecorder
	readFromHits int
}

func (s *spySendfileRecorder) ReadFrom(r io.Reader) (int64, error) {
	s.readFromHits++
	return io.Copy(s.ResponseRecorder, r)
}

func TestPipelinePhase2BRewriteDevModAndStaticBaseline(t *testing.T) {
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
	config.Store(&cfg, map[string]string{})
	safe.Init()
	appfirewall.ShutdownWAF()

	root := t.TempDir()
	outside := t.TempDir()

	appFile := filepath.Join(root, "app.txt")
	content := strings.Repeat("hello-static-phase2b-", 32)
	if err := os.WriteFile(appFile, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2025, 10, 21, 7, 28, 0, 0, time.UTC)
	if err := os.Chtimes(appFile, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("SECRET=1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "custom404.html"), []byte("custom-404-page"), 0o644); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("outside-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(root, "link.txt")
	hasSymlink := os.Symlink(secretFile, symlinkPath) == nil

	cfgs := []listener.ListenCfg{
		{
			ServerName: "p2b.example",
			Path:       "^/redir$",
			PathRe:     regexp.MustCompile(`^/redir$`),
			Type:       config.REWRITE,
			ReWrite:    "https://target.example/new",
		},
		{
			ServerName:    "p2b.example",
			Path:          "^/perm$",
			PathRe:        regexp.MustCompile(`^/perm$`),
			Type:          config.REWRITE,
			ReWrite:       "https://target.example/perm",
			ReWriteStatus: http.StatusMovedPermanently,
		},
		{
			ServerName: "p2b.example",
			Path:       "^/dev$",
			PathRe:     regexp.MustCompile(`^/dev$`),
			Type:       config.DEVMOD,
		},
		{
			ServerName:    "p2b.example",
			Path:          "^/",
			PathRe:        regexp.MustCompile(`^/`),
			Type:          config.LOCAL,
			StaticRoot:    root,
			SymlinkPolicy: "reject",
			Zip:           config.ZIP_GZIP,
			ErrorNotFound: "custom404.html",
		},
	}
	lis := &listener.Listener{
		HostMap: map[string][]listener.ListenCfg{"p2b.example": cfgs},
		Cfg:     cfgs,
	}
	p := pipeline.New(lis, BuildPipelineHooks(DefaultPipelineContentHandlers()))

	// 1. Rewrite：GET 默认 302、POST 默认 307、显式 301。
	rec302 := httptest.NewRecorder()
	p.ServeHTTP(rec302, httptest.NewRequest(http.MethodGet, "http://p2b.example/redir", nil))
	if rec302.Code != http.StatusFound || rec302.Header().Get("Location") != "https://target.example/new" {
		t.Fatalf("GET /redir got code=%d loc=%q", rec302.Code, rec302.Header().Get("Location"))
	}
	rec307 := httptest.NewRecorder()
	p.ServeHTTP(rec307, httptest.NewRequest(http.MethodPost, "http://p2b.example/redir", nil))
	if rec307.Code != http.StatusTemporaryRedirect {
		t.Fatalf("POST /redir got code=%d, want 307", rec307.Code)
	}
	rec301 := httptest.NewRecorder()
	p.ServeHTTP(rec301, httptest.NewRequest(http.MethodGet, "http://p2b.example/perm", nil))
	if rec301.Code != http.StatusMovedPermanently {
		t.Fatalf("GET /perm got code=%d, want 301", rec301.Code)
	}

	// 2. DevMod：返回 200 + "this is dev mod"。
	recDev := httptest.NewRecorder()
	p.ServeHTTP(recDev, httptest.NewRequest(http.MethodGet, "http://p2b.example/dev", nil))
	if recDev.Code != http.StatusOK || recDev.Body.String() != "this is dev mod" {
		t.Fatalf("GET /dev got code=%d body=%q", recDev.Code, recDev.Body.String())
	}

	// 3. Static 未压缩直发：验证命中 io.ReaderFrom（sendfile 快速路径）、弱 ETag、安全头与 Vary。
	spy := &spySendfileRecorder{ResponseRecorder: httptest.NewRecorder()}
	p.ServeHTTP(spy, httptest.NewRequest(http.MethodGet, "http://p2b.example/app.txt", nil))
	if spy.Code != http.StatusOK || spy.Body.String() != content {
		t.Fatalf("GET /app.txt got code=%d len=%d", spy.Code, spy.Body.Len())
	}
	if spy.readFromHits == 0 {
		t.Fatal("expected uncompressed static ServeContent to hit underlying io.ReaderFrom (sendfile path)")
	}
	etag := spy.Header().Get("ETag")
	if !strings.HasPrefix(etag, `W/"`) {
		t.Fatalf("expected weak ETag, got %q", etag)
	}
	if spy.Header().Get("X-Content-Type-Options") != "nosniff" || spy.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatalf("missing security/vary headers: %+v", spy.Header())
	}

	// 4. RFC 9110 §13.2.2 条件优先级：If-None-Match 匹配回 304；不匹配时即使 IMS 匹配也必须回 200。
	req304 := httptest.NewRequest(http.MethodGet, "http://p2b.example/app.txt", nil)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	p.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
		t.Fatalf("matching If-None-Match got code=%d body=%q", rec304.Code, rec304.Body.String())
	}

	reqMismatch := httptest.NewRequest(http.MethodGet, "http://p2b.example/app.txt", nil)
	reqMismatch.Header.Set("If-None-Match", `W/"other"`)
	reqMismatch.Header.Set("If-Modified-Since", mtime.Format(http.TimeFormat))
	rec200 := httptest.NewRecorder()
	p.ServeHTTP(rec200, reqMismatch)
	if rec200.Code != http.StatusOK {
		t.Fatalf("mismatched If-None-Match with matching IMS must return 200, got %d", rec200.Code)
	}

	// 5. Range 206 Partial Content。
	reqRange := httptest.NewRequest(http.MethodGet, "http://p2b.example/app.txt", nil)
	reqRange.Header.Set("Range", "bytes=0-4")
	recRange := httptest.NewRecorder()
	p.ServeHTTP(recRange, reqRange)
	if recRange.Code != http.StatusPartialContent || recRange.Body.String() != "hello" {
		t.Fatalf("Range got code=%d body=%q", recRange.Code, recRange.Body.String())
	}

	// 6. 实时 gzip 压缩协商。
	reqGzip := httptest.NewRequest(http.MethodGet, "http://p2b.example/app.txt", nil)
	reqGzip.Header.Set("Accept-Encoding", "gzip")
	recGzip := httptest.NewRecorder()
	p.ServeHTTP(recGzip, reqGzip)
	if recGzip.Code != http.StatusOK || recGzip.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip got code=%d ce=%q", recGzip.Code, recGzip.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(recGzip.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	unzipped, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || string(unzipped) != content {
		t.Fatalf("unzipped mismatch: err=%v len=%d", err, len(unzipped))
	}

	// 7. 隐藏路径 .env、自定义 404 与 symlink_policy=reject。
	recHidden := httptest.NewRecorder()
	p.ServeHTTP(recHidden, httptest.NewRequest(http.MethodGet, "http://p2b.example/.env", nil))
	if recHidden.Code != http.StatusNotFound || recHidden.Body.String() != "custom-404-page" {
		t.Fatalf("hidden .env got code=%d body=%q", recHidden.Code, recHidden.Body.String())
	}
	if hasSymlink && runtime.GOOS != "windows" {
		recLink := httptest.NewRecorder()
		p.ServeHTTP(recLink, httptest.NewRequest(http.MethodGet, "http://p2b.example/link.txt", nil))
		if recLink.Code != http.StatusNotFound {
			t.Fatalf("symlink_policy=reject got code=%d, want 404", recLink.Code)
		}
	}
}
