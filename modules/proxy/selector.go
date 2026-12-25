package proxy

import (
	"hash/fnv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Selector 定义负载均衡选择策略接口。
// excluded 标记本次请求重试中已失败的节点下标；返回选中下标、节点及是否持有半开探活票。
type Selector interface {
	Select(nodes []*Upstream, clientIP string, excluded map[int]bool, now time.Time) (idx int, node *Upstream, probing bool)
}

func newSelector(policy string, nodes []*Upstream) Selector {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "weighted_rr":
		return &weightedRRSelector{current: make([]int, len(nodes))}
	case "least_conn":
		return &leastConnSelector{}
	case "ip_hash":
		return &ipHashSelector{}
	default:
		return &roundRobinSelector{}
	}
}

type candidate struct {
	idx     int
	node    *Upstream
	probing bool
}

// collectCandidates 收集所有未排除且健康可用的节点；
// 若全部不可用，按防雪崩策略回落为全部未排除节点（兜底试探）。
func collectCandidates(nodes []*Upstream, excluded map[int]bool, now time.Time) []candidate {
	healthy := make([]candidate, 0, len(nodes))
	fallback := make([]candidate, 0, len(nodes))
	for i, n := range nodes {
		if excluded != nil && excluded[i] {
			continue
		}
		fallback = append(fallback, candidate{idx: i, node: n})
		if ok, probing := n.TryAcquire(now); ok {
			healthy = append(healthy, candidate{idx: i, node: n, probing: probing})
		}
	}
	if len(healthy) > 0 {
		return healthy
	}
	return fallback
}

// releaseUnusedProbes 释放未被最终选中的半开探活票，避免探活标志泄漏。
func releaseUnusedProbes(cands []candidate, chosenIdx int) {
	for _, c := range cands {
		if c.probing && c.idx != chosenIdx {
			c.node.halfOpenProbing.Store(false)
		}
	}
}

// roundRobinSelector 无锁轮询策略。
type roundRobinSelector struct {
	next atomic.Uint64
}

func (s *roundRobinSelector) Select(nodes []*Upstream, _ string, excluded map[int]bool, now time.Time) (int, *Upstream, bool) {
	cands := collectCandidates(nodes, excluded, now)
	if len(cands) == 0 {
		return -1, nil, false
	}
	pos := int((s.next.Add(1) - 1) % uint64(len(cands)))
	chosen := cands[pos]
	releaseUnusedProbes(cands, chosen.idx)
	return chosen.idx, chosen.node, chosen.probing
}

// weightedRRSelector 实现 Nginx 平滑加权轮询（Smooth Weighted Round-Robin）：
// 每轮各候选节点 current += weight，选出最大者并减去 totalWeight，分布均匀无突发。
type weightedRRSelector struct {
	mu      sync.Mutex
	current []int
}

func (s *weightedRRSelector) Select(nodes []*Upstream, _ string, excluded map[int]bool, now time.Time) (int, *Upstream, bool) {
	cands := collectCandidates(nodes, excluded, now)
	if len(cands) == 0 {
		return -1, nil, false
	}

	s.mu.Lock()
	if len(s.current) != len(nodes) {
		s.current = make([]int, len(nodes))
	}
	total := 0
	bestPos := 0
	for i, c := range cands {
		w := c.node.Weight
		if w <= 0 {
			w = 1
		}
		s.current[c.idx] += w
		total += w
		if i == 0 || s.current[c.idx] > s.current[cands[bestPos].idx] {
			bestPos = i
		}
	}
	chosen := cands[bestPos]
	s.current[chosen.idx] -= total
	s.mu.Unlock()

	releaseUnusedProbes(cands, chosen.idx)
	return chosen.idx, chosen.node, chosen.probing
}

// leastConnSelector 最少活跃连接策略（连接数相同时按权重优先、轮询破平）。
type leastConnSelector struct {
	tie atomic.Uint64
}

func (s *leastConnSelector) Select(nodes []*Upstream, _ string, excluded map[int]bool, now time.Time) (int, *Upstream, bool) {
	cands := collectCandidates(nodes, excluded, now)
	if len(cands) == 0 {
		return -1, nil, false
	}
	start := int((s.tie.Add(1) - 1) % uint64(len(cands)))
	best := cands[start]
	bestConns := best.node.ActiveConns()
	for offset := 1; offset < len(cands); offset++ {
		c := cands[(start+offset)%len(cands)]
		conns := c.node.ActiveConns()
		if conns < bestConns {
			best = c
			bestConns = conns
		}
	}
	releaseUnusedProbes(cands, best.idx)
	return best.idx, best.node, best.probing
}

// ipHashSelector 基于客户端 IP 的 FNV-1a 哈希，将同一客户端尽量粘滞到同一可用节点。
type ipHashSelector struct{}

func (s *ipHashSelector) Select(nodes []*Upstream, clientIP string, excluded map[int]bool, now time.Time) (int, *Upstream, bool) {
	cands := collectCandidates(nodes, excluded, now)
	if len(cands) == 0 {
		return -1, nil, false
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(clientIP))
	chosen := cands[int(h.Sum32())%len(cands)]
	releaseUnusedProbes(cands, chosen.idx)
	return chosen.idx, chosen.node, chosen.probing
}
