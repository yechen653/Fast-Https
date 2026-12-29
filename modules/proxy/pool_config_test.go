package proxy

import (
	"net"
	"testing"
	"time"
)

func newDummyProxyForPool(t *testing.T) *Proxy {
	t.Helper()
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})
	p := &Proxy{ProxyConn: c1}
	p.Close = p.close
	return p
}

func TestConnPoolReconfigureCapacityAndIdleTTL(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = time.Now })

	cp := newConnPool(4, 30*time.Second)
	for i := 0; i < 4; i++ {
		cp.put("10.0.0.1:8080", newDummyProxyForPool(t))
	}
	if got := cp.idleCount.Load(); got != 4 {
		t.Fatalf("expected 4 idle conns, got %d", got)
	}

	// 动态缩容到 maxIdle=2：多余的 2 条旧空闲连接必须立即被关闭回收。
	cp.reconfigure(2, 10*time.Second)
	if got := cp.idleCount.Load(); got != 2 {
		t.Fatalf("expected 2 idle conns after shrinking maxIdle, got %d", got)
	}

	// 推进时钟超过新的 10s TTL：再次 get 必须丢弃过期连接并触发 dial。
	timeNow = func() time.Time { return now.Add(11 * time.Second) }
	dialed := false
	_, err := cp.get("10.0.0.1:8080", func() (*Proxy, error) {
		dialed = true
		return newDummyProxyForPool(t), nil
	})
	if err != nil || !dialed {
		t.Fatalf("expected dial after exceeding reconfigured 10s TTL, dialed=%v err=%v", dialed, err)
	}
}
