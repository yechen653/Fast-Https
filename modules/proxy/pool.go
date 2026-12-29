package proxy

import (
	"sync"
	"sync/atomic"
	"time"

	"fast-https/config"
	"fast-https/infra/logging"
)

// upstreamPool 复用到同一个上游的空闲连接。
//
// 代理请求的延迟大头是每请求一次的 TCP/TLS 握手：客户端侧的
// keep-alive 早已复用，上游侧此前每个请求都重新 net.Dial。
// 池按"归一化后的上游地址"分组；借出的连接在请求结束后归还，
// 空闲超过 idleTTL 或超出 maxIdle 的连接被关闭。
var upstreamPoolInstance = newConnPool(8, 30*time.Second)

func upstreamPool() *connPool { return upstreamPoolInstance }

// ReconcilePool 按当前配置的 upstream_keepalive / keepalive_timeout 动态调整全局连接池参数（PRX-009）。
func ReconcilePool() {
	p := config.Current().Proxy
	upstreamPoolInstance.reconfigure(p.UpstreamKeepaliveMax(), p.KeepaliveTimeoutDuration())
}

// timeNow 仅供测试注入时钟。
var timeNow = time.Now

type pooledIdle struct {
	p        *Proxy
	lastUsed time.Time
}

type connPool struct {
	mu        sync.Mutex
	idle      map[string][]*pooledIdle
	maxIdle   int
	idleTTL   time.Duration
	sweep     sync.Once
	idleCount atomic.Int64
}

func newConnPool(maxIdle int, idleTTL time.Duration) *connPool {
	cp := &connPool{
		idle:    make(map[string][]*pooledIdle),
		maxIdle: maxIdle,
		idleTTL: idleTTL,
	}
	return cp
}

func (cp *connPool) reconfigure(maxIdle int, idleTTL time.Duration) {
	if maxIdle <= 0 {
		maxIdle = 8
	}
	if idleTTL <= 0 {
		idleTTL = 30 * time.Second
	}
	var toClose []*Proxy
	cp.mu.Lock()
	cp.maxIdle = maxIdle
	cp.idleTTL = idleTTL
	now := timeNow()
	for addr, list := range cp.idle {
		kept := list[:0]
		for _, item := range list {
			if now.Sub(item.lastUsed) >= idleTTL {
				toClose = append(toClose, item.p)
				cp.idleCount.Add(-1)
				continue
			}
			kept = append(kept, item)
		}
		if len(kept) > maxIdle {
			excess := len(kept) - maxIdle
			for _, item := range kept[:excess] {
				toClose = append(toClose, item.p)
				cp.idleCount.Add(-1)
			}
			kept = kept[excess:]
		}
		if len(kept) == 0 {
			delete(cp.idle, addr)
		} else {
			cp.idle[addr] = kept
		}
	}
	cp.mu.Unlock()
	for _, p := range toClose {
		_ = p.Close()
	}
}

// get 借一条到 addr 的空闲连接；没有就 dial。空闲过久的连接上游
// 可能已经关闭，直接丢弃。
func (cp *connPool) get(addr string, dial func() (*Proxy, error)) (*Proxy, error) {
	cp.startSweeper()
	cp.mu.Lock()
	for len(cp.idle[addr]) > 0 {
		last := len(cp.idle[addr]) - 1
		pc := cp.idle[addr][last]
		cp.idle[addr] = cp.idle[addr][:last]
		cp.idleCount.Add(-1)
		ttl := cp.idleTTL
		cp.mu.Unlock()

		if timeNow().Sub(pc.lastUsed) < ttl {
			pc.p.reused = true
			return pc.p, nil
		}
		_ = pc.p.Close()
		cp.mu.Lock()
	}
	cp.mu.Unlock()
	return dial()
}

// put 归还一条健康连接。池已满时直接关闭。
func (cp *connPool) put(addr string, p *Proxy) {
	if p == nil || p.isClosed() {
		return
	}
	cp.mu.Lock()
	if len(cp.idle[addr]) >= cp.maxIdle {
		cp.mu.Unlock()
		_ = p.Close()
		return
	}
	cp.idle[addr] = append(cp.idle[addr], &pooledIdle{p: p, lastUsed: timeNow()})
	cp.idleCount.Add(1)
	cp.mu.Unlock()
}

// startSweeper 周期性关闭超过空闲时长的连接，避免不再有流量的
// 上游把句柄一直挂在池里。
func (cp *connPool) startSweeper() {
	cp.sweep.Do(func() {
		go func() {
			ticker := time.NewTicker(cp.idleTTL / 2)
			defer ticker.Stop()
			for range ticker.C {
				n := cp.sweepExpired()
				if n > 0 {
					logging.ConsoleLog.Debug().Msgf("proxy pool closed %d expired idle connections", n)
				}
			}
		}()
	})
}

func (cp *connPool) sweepExpired() int {
	now := timeNow()
	var expired []*Proxy
	cp.mu.Lock()
	for addr, conns := range cp.idle {
		kept := conns[:0]
		for _, pc := range conns {
			if now.Sub(pc.lastUsed) >= cp.idleTTL {
				expired = append(expired, pc.p)
				cp.idleCount.Add(-1)
			} else {
				kept = append(kept, pc)
			}
		}
		if len(kept) == 0 {
			delete(cp.idle, addr)
		} else {
			cp.idle[addr] = kept
		}
	}
	cp.mu.Unlock()
	for _, p := range expired {
		p.Close()
	}
	return len(expired)
}

func (cp *connPool) idleLen() int {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	n := 0
	for _, conns := range cp.idle {
		n += len(conns)
	}
	return n
}
