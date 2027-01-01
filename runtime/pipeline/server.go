package pipeline

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"strings"

	"fast-https/config"
	"fast-https/infra/logging"
)

const (
	defaultMaxConcurrentStreams = 250
	headerStackSlack            = 64 * 1024
)

// ServerOptions 控制统一 HTTP/1.1 + HTTP/2 标准库服务器的构建参数。
type ServerOptions struct {
	EnableHTTP2 bool
	BaseContext context.Context
}

// NewHTTPServer 构造统一承载 HTTP/1.1 与（可选）HTTP/2 的标准库 http.Server，
// 所有超时与头部大小上限均对齐当前 config.Current().Limit 配置。
func NewHTTPServer(handler http.Handler, opts ServerOptions) *http.Server {
	limits := config.Current().Limit
	readTimeout := limits.ReadTimeoutDuration()
	writeTimeout := limits.WriteTimeoutDuration()
	headerLimit := limits.MaxHeaderSize
	if headerLimit <= 0 {
		headerLimit = config.DEFAULT_MAX_HEADER_SIZE
	}

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	if opts.EnableHTTP2 {
		protocols.SetHTTP2(true)
	}

	baseCtx := opts.BaseContext
	if baseCtx == nil {
		baseCtx = context.Background()
	} else {
		// 必须剥离取消信号：否则停机/reload 取消监听 ctx 时，在途请求的 r.Context()
		// 会被瞬间 cancel，导致反向代理等在途请求来不及被 srv.Shutdown 优雅排空就报 502。
		baseCtx = context.WithoutCancel(baseCtx)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: readTimeout,
		IdleTimeout:       readTimeout,
		MaxHeaderBytes:    headerLimit + headerStackSlack,
		Protocols:         protocols,
		ErrorLog:          log.New(stdServerLogWriter{}, "", 0),
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
	if opts.EnableHTTP2 {
		srv.HTTP2 = &http.HTTP2Config{
			MaxConcurrentStreams: defaultMaxConcurrentStreams,
			WriteByteTimeout:     writeTimeout,
		}
	}
	return srv
}

// ServeWithContext 在给定监听器上运行 srv，并在 ctx 取消时按 shutdown_timeout 优雅排空在途请求。
func ServeWithContext(ctx context.Context, srv *http.Server, ln net.Listener) error {
	stopped := make(chan struct{})
	shutdownDone := make(chan struct{})

	go func() {
		defer close(shutdownDone)
		select {
		case <-ctx.Done():
			timeout := config.Current().Limit.ShutdownTimeoutDuration()
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
			defer cancel()
			if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, context.Canceled) {
				logging.ConsoleLog.Debug().Err(err).Msg("pipeline: http.Server graceful shutdown finished with error")
			}
		case <-stopped:
		}
	}()

	err := srv.Serve(ln)
	close(stopped)
	<-shutdownDone
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type stdServerLogWriter struct{}

func (stdServerLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if msg != "" {
		logging.ConsoleLog.Debug().Str("component", "net/http").Msg(msg)
	}
	return len(p), nil
}
