// Package pipeline 提供基于标准库 net/http 与 Nginx 风格固定阶段管线的数据面引擎。
package pipeline

import (
	"net"

	"fast-https/config"
	"fast-https/runtime/metrics"
)

// ConnAllowFunc 是连接级准入钩子（黑名单、全局连接限流）。
// 返回 false 表示拒绝连接，ConnFilterListener 会立即关闭底层 TCP 连接，
// 避免恶意流量进入 http.Server 分配 goroutine 与 HTTP 解析缓冲。
type ConnAllowFunc func(conn net.Conn) bool

// ConnFilterListener 包装真实 net.Listener，在 Accept() 返回给 http.Server 之前
// 执行连接级安全拦截。来自可信代理（trusted_proxies / set_real_ip_from）的连接
// 在此阶段放行，延后到 Phase 2（POST_READ）剥离真实客户端 IP 后再复检。
type ConnFilterListener struct {
	net.Listener
	allow ConnAllowFunc
}

// NewConnFilterListener 构造带连接级过滤能力的监听器包装器。
func NewConnFilterListener(inner net.Listener, allow ConnAllowFunc) *ConnFilterListener {
	return &ConnFilterListener{
		Listener: inner,
		allow:    allow,
	}
}

// Accept 接收新连接并在进入 HTTP 协议栈前执行连接级拦截。
func (l *ConnFilterListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.allow == nil {
			return conn, nil
		}
		// 可信代理直连在解析 HTTP 头之前无法获知真实客户端 IP，
		// 必须放行到 Phase 2（POST_READ）剥离 XFF / X-Real-IP 后再检查。
		if conn.RemoteAddr() != nil && config.Current().Proxy.IsRealIPTrusted(conn.RemoteAddr().String()) {
			return conn, nil
		}
		if !l.allow(conn) {
			metrics.NoteRejected()
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}
