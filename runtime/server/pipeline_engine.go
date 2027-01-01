package server

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"

	"fast-https/infra/logging"
	"fast-https/runtime/listener"
	"fast-https/runtime/metrics"
	"fast-https/runtime/pipeline"
)

type pipelineEngineConfig struct {
	connAllow pipeline.ConnAllowFunc
	hooks     pipeline.Hooks
}

var (
	pipelineEngineCfg atomic.Pointer[pipelineEngineConfig]
	// stdlibPipelineMode: 0=按环境变量 FAST_HTTPS_STDLIB_PIPELINE 决定，1=强制开启，-1=强制关闭。
	stdlibPipelineMode atomic.Int32
)

// RegisterPipelineEngine 由组合根（cmd/internal/servicecmd）在启动前注册标准库 net/http 管线的钩子。
func RegisterPipelineEngine(connAllow pipeline.ConnAllowFunc, hooks pipeline.Hooks) {
	pipelineEngineCfg.Store(&pipelineEngineConfig{
		connAllow: connAllow,
		hooks:     hooks,
	})
}

// SetUseStdlibPipeline 显式开启或关闭标准库 net/http 双引擎开关（主要供测试与灰度切换使用）。
func SetUseStdlibPipeline(enabled bool) {
	if enabled {
		stdlibPipelineMode.Store(1)
	} else {
		stdlibPipelineMode.Store(-1)
	}
}

// ResetStdlibPipelineMode 恢复由环境变量 FAST_HTTPS_STDLIB_PIPELINE 决定引擎模式。
func ResetStdlibPipelineMode() {
	stdlibPipelineMode.Store(0)
}

// UseStdlibPipeline 报告当前是否启用标准库 net/http + Nginx 固定 7 阶段管线引擎。
// 默认开启（返回 true）；设置 FAST_HTTPS_STDLIB_PIPELINE=0/false 或调用 SetUseStdlibPipeline(false) 可紧急回退旧引擎。
func UseStdlibPipeline() bool {
	switch stdlibPipelineMode.Load() {
	case 1:
		return true
	case -1:
		return false
	default:
		v := strings.TrimSpace(os.Getenv("FAST_HTTPS_STDLIB_PIPELINE"))
		if v == "0" || strings.EqualFold(v, "false") {
			return false
		}
		return true
	}
}

// serveListenerStdlib 使用统一标准库 http.Server + ConnFilterListener 托管 HTTP/1.1 与 HTTP/2 端口。
//
// 生命周期契约：
//   - 通过 s.connWg 纳入 Server.drainConnections 等待集合，停机时由 ServeWithContext 按 shutdown_timeout 排空在途请求；
//   - 同端口热重载（路由/证书变更）直接通过 lis.Hosts()/lis.certs 快照实时生效，无需重启 http.Server；
//   - 端口移除或协议类型重建时，lis.Cancel() 触发 ServeWithContext 调用 srv.Shutdown 优雅排空（H2 发 GOAWAY）；
//   - 注意：http.Server 的 ReadHeaderTimeout/IdleTimeout/MaxHeaderBytes 在端口建立时固化，
//     若 reload 修改了全局超时参数，需在端口重建或重启后生效。
func (s *Server) serveListenerStdlib(lis *listener.Listener, engineCfg *pipelineEngineConfig) {
	ctx := lis.Ctx
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		if lis.Lfd != nil {
			_ = lis.Lfd.Close()
		}
		return
	}
	s.connWg.Add(1)
	s.mu.Unlock()
	defer s.connWg.Done()

	p := pipeline.New(lis, engineCfg.hooks)
	srv := pipeline.NewHTTPServer(p, pipeline.ServerOptions{
		EnableHTTP2: lis.LisType == listener.LisTypeH2,
		BaseContext: ctx,
	})
	srv.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			metrics.ConnAccepted()
		case http.StateClosed, http.StateHijacked:
			metrics.ConnClosed()
		}
	}

	filteredLn := pipeline.NewConnFilterListener(lis.Lfd, engineCfg.connAllow)
	if err := pipeline.ServeWithContext(ctx, srv, filteredLn); err != nil && ctx.Err() == nil {
		logging.ConsoleLog.Debug().Err(err).Str("port", lis.Port).Msg("stdlib pipeline server exited with error")
	}
	logging.ConsoleLog.Debug().Msgf("stdlib pipeline listening :%s shutdown", lis.Port)
}
