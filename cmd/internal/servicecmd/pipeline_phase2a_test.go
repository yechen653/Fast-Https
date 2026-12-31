package servicecmd

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"fast-https/config"
	"fast-https/infra/logging"
	"fast-https/modules/appfirewall"
	"fast-https/modules/auth"
	"fast-https/modules/safe"
	"fast-https/runtime/dynlog"
	"fast-https/runtime/listener"
	"fast-https/runtime/pipeline"
)

func TestPipelinePhase2ASecurityHeadersAuthBlacklistLimitWAFAndAccessLog(t *testing.T) {
	// 隔离日志目录，验证安全日志（WAF/黑名单）与访问日志（dynlog）真实落盘字段。
	logDir := t.TempDir()
	logging.SetConsoleEcho(false)
	t.Cleanup(func() {
		logging.CloseLogFiles()
		logging.SetConsoleEcho(true)
	})
	if err := logging.Open(logDir); err != nil {
		t.Fatalf("logging.Open: %v", err)
	}
	dynlog.LogRegister()

	// 配置安全响应头、黑名单与 WAF（enforce 模式）。
	prevCfg := config.Current()
	t.Cleanup(func() {
		config.Store(prevCfg, map[string]string{})
		safe.Init()
		appfirewall.ShutdownWAF()
	})

	bcryptHash, err := auth.HashPassword("s3cret")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	cfg := *prevCfg
	cfg.BlackList = []string{"203.0.113.50"}
	cfg.Limit.Rate = 0
	cfg.Limit.Burst = 0
	cfg.Security = &config.SecurityConfig{
		Headers: config.SecurityHeaders{
			FrameOptions: "DENY",
		},
	}
	cfg.Waf = &config.WAFConfig{
		Mode:           "enforce",
		BlockThreshold: 50,
		LogThreshold:   25,
	}
	cfg.Servers = []config.Server{
		{
			Listen:     "8080",
			ServerName: "sec.example",
			Path: []config.Path{
				{
					PathName:    "/protected",
					PathType:    config.LOCAL,
					AppFireWall: []string{"sqli", "xss"},
				},
			},
		},
	}
	config.Store(&cfg, map[string]string{})
	safe.Init()
	if err := appfirewall.BuildWAF(&cfg); err != nil {
		t.Fatalf("BuildWAF: %v", err)
	}
	t.Cleanup(func() { appfirewall.ShutdownWAF() })

	// 构造带 location 限流、bcrypt Basic Auth 与 WAF 策略的监听器配置。
	locCfg := listener.ListenCfg{
		ID:          0,
		ServerName:  "sec.example",
		Path:        "^/protected",
		PathRe:      regexp.MustCompile(`^/protected`),
		Type:        config.LOCAL,
		Auth:        config.PathAuth{AuthType: "basic", User: "alice", Pswd: bcryptHash, Realm: "Admin"},
		AppFireWall: []string{"sqli", "xss"},
	}
	lis := &listener.Listener{
		HostMap: map[string][]listener.ListenCfg{"sec.example": {locCfg}},
		Cfg:     []listener.ListenCfg{locCfg},
	}

	hooks := BuildPipelineHooks(map[uint16]pipeline.ContentHandler{
		config.LOCAL: func(c *listener.ListenCfg, st *pipeline.RequestState, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("phase2a-ok"))
		},
	})
	p := pipeline.New(lis, hooks)

	validAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cret"))

	// 1. 黑名单 IP 在 Phase 2 被拦截返回 403，且安全响应头已由 StatusWriter 自动补齐。
	reqBan := httptest.NewRequest(http.MethodGet, "http://sec.example/protected", nil)
	reqBan.RemoteAddr = "203.0.113.50:12345"
	recBan := httptest.NewRecorder()
	p.ServeHTTP(recBan, reqBan)
	if recBan.Code != http.StatusForbidden {
		t.Fatalf("blacklisted IP status = %d, want 403", recBan.Code)
	}
	if recBan.Header().Get("X-Content-Type-Options") != "nosniff" || recBan.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("security headers missing on 403: %+v", recBan.Header())
	}

	// 2. 未携带认证凭据在 Phase 6a 被 Basic Auth 拦截返回 401 + WWW-Authenticate。
	reqNoAuth := httptest.NewRequest(http.MethodGet, "http://sec.example/protected", nil)
	reqNoAuth.RemoteAddr = "198.51.100.10:23456"
	recNoAuth := httptest.NewRecorder()
	p.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized || !strings.Contains(recNoAuth.Header().Get("WWW-Authenticate"), `realm="Admin"`) {
		t.Fatalf("unauth got code=%d hdr=%q", recNoAuth.Code, recNoAuth.Header().Get("WWW-Authenticate"))
	}

	// 3. 认证通过但携带 SQLi 攻击载荷在 Phase 6b 被 WAF 拦截返回 403。
	reqSQLi := httptest.NewRequest(http.MethodGet, "http://sec.example/protected?id=1%20UNION%20SELECT%201,2,3--", nil)
	reqSQLi.RemoteAddr = "198.51.100.11:23457"
	reqSQLi.Header.Set("Authorization", validAuth)
	recSQLi := httptest.NewRecorder()
	p.ServeHTTP(recSQLi, reqSQLi)
	if recSQLi.Code != http.StatusForbidden {
		t.Fatalf("SQLi payload status = %d, want 403", recSQLi.Code)
	}

	// 4. 合法认证 + 正常请求直达 Phase 7 返回 200，同时带齐安全响应头并写出访问日志。
	reqOK := httptest.NewRequest(http.MethodGet, "http://sec.example/protected?page=1", nil)
	reqOK.RemoteAddr = "198.51.100.12:23458"
	reqOK.Header.Set("Authorization", validAuth)
	reqOK.Header.Set("User-Agent", "Phase2A-TestAgent")
	recOK := httptest.NewRecorder()
	p.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK || recOK.Body.String() != "phase2a-ok" {
		t.Fatalf("valid request got code=%d body=%q", recOK.Code, recOK.Body.String())
	}
	if recOK.Header().Get("X-Content-Type-Options") != "nosniff" || recOK.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("security headers missing on 200: %+v", recOK.Header())
	}

	// 刷新日志并核对 access.log 与 safe.log 审计字段。
	logging.CloseLogFiles()
	accessRaw, err := os.ReadFile(filepath.Join(logDir, logging.AccessLogName))
	if err != nil {
		t.Fatalf("read access.log: %v", err)
	}
	if !strings.Contains(string(accessRaw), "Phase2A-TestAgent") || !strings.Contains(string(accessRaw), `"status":200`) {
		t.Fatalf("access.log missing expected fields:\n%s", accessRaw)
	}

	safeRaw, err := os.ReadFile(filepath.Join(logDir, logging.SafeLogName))
	if err != nil {
		t.Fatalf("read safe.log: %v", err)
	}
	if !strings.Contains(string(safeRaw), `"event_type":"waf_block"`) || !strings.Contains(string(safeRaw), `"reason":"blacklist"`) {
		t.Fatalf("safe.log missing expected waf/blacklist audit fields:\n%s", safeRaw)
	}
}
