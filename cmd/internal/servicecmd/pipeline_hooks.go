package servicecmd

import (
	"net/http"
	"time"

	"fast-https/modules/appfirewall"
	"fast-https/modules/auth"
	"fast-https/modules/certmanager"
	"fast-https/modules/safe"
	"fast-https/runtime/dynlog"
	"fast-https/runtime/pipeline"
)

// PipelineConnAllow 返回供 pipeline.ConnFilterListener 使用的连接级准入钩子（Accept 前黑名单/全局限流）。
func PipelineConnAllow() pipeline.ConnAllowFunc {
	return safe.AllowConn
}

// BuildPipelineHooks 在组合根装配标准库 net/http 固定 7 阶段管线的全部安全与观测钩子。
// 严格遵守分层红线：modules/* 不依赖 runtime/pipeline，统一由此处接线。
func BuildPipelineHooks(contentHandlers map[uint16]pipeline.ContentHandler) pipeline.Hooks {
	return pipeline.Hooks{
		CheckRequestFilter: safe.CheckHTTPRequest,
		HandleACME:         certmanager.HandleHTTP01,
		CheckLocationLimit: safe.CheckHTTPLocationLimit,
		CheckAuth:          auth.CheckHTTPRequest,
		CheckWAF:           appfirewall.AllowedHTTP,
		ContentHandlers:    contentHandlers,
		OnAccessLog: func(st *pipeline.RequestState, status int, written int64, _ time.Duration, r *http.Request) {
			var pathType uint16
			if st != nil && st.Location != nil {
				pathType = st.Location.Type
			}
			remoteAddr := r.RemoteAddr
			if st != nil && st.ClientIP != "" {
				remoteAddr = st.ClientIP
			}
			dynlog.LogHTTP(dynlog.HTTPRecord{
				RemoteAddr: remoteAddr,
				Type:       pathType,
				Method:     r.Method,
				Path:       r.URL.Path,
				Host:       r.Host,
				Status:     status,
				Size:       written,
				UserAgent:  r.UserAgent(),
			})
		},
	}
}
