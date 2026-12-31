package proxy

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"fast-https/config"
)

type cachedTransport struct {
	tr *http.Transport
}

var (
	httpTransportMu    sync.RWMutex
	httpTransportCache = map[string]cachedTransport{}
)

// getHTTPTransport 返回按上游 TLS 策略（CA/SNI/InsecureSkipVerify + CA 文件 mtime）与超时参数隔离缓存的 *http.Transport。
// 关键约束：
//   - DisableCompression: true —— 防止 Go 标准库私自替上游追加 Accept-Encoding: gzip 并静默解压，
//     保持透明代理与代理缓存的压缩协商语义；
//   - 不同 ProxySSL 策略绝不共享同一个 *http.Transport，避免跳过校验建立的连接被严格校验路由复用。
func getHTTPTransport(scheme, addr string, sslCfg config.ProxySSL) (*http.Transport, error) {
	dialTimeout := config.Current().Proxy.UpstreamTimeoutDuration()
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	idleTimeout := 30 * time.Second
	maxIdlePerHost := 32

	caSig := ""
	caPath := strings.TrimSpace(sslCfg.CA)
	if scheme == "https" && caPath != "" && !sslCfg.InsecureSkipVerify {
		if info, err := os.Stat(caPath); err == nil {
			caSig = fmt.Sprintf("%d:%d", info.ModTime().UnixNano(), info.Size())
		}
	}

	key := scheme + "|" + addr +
		"|sni=" + upstreamServerName(addr, sslCfg) +
		"|ca=" + caPath + "|" + caSig +
		"|insecure=" + strconv.FormatBool(sslCfg.InsecureSkipVerify) +
		"|dial=" + dialTimeout.String()

	httpTransportMu.RLock()
	if cached, ok := httpTransportCache[key]; ok {
		httpTransportMu.RUnlock()
		return cached.tr, nil
	}
	httpTransportMu.RUnlock()

	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          maxIdlePerHost * 8,
		MaxIdleConnsPerHost:   maxIdlePerHost,
		IdleConnTimeout:       idleTimeout,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: config.Current().Limit.ReadTimeoutDuration(),
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true,
	}

	if scheme == "https" {
		tlsCfg, err := buildUpstreamTLSConfig(addr, sslCfg)
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig = tlsCfg
	}

	httpTransportMu.Lock()
	if existing, ok := httpTransportCache[key]; ok {
		httpTransportMu.Unlock()
		tr.CloseIdleConnections()
		return existing.tr, nil
	}
	httpTransportCache[key] = cachedTransport{tr: tr}
	httpTransportMu.Unlock()
	return tr, nil
}
