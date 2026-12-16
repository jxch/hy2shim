package client

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"hy2shim/internal/config"
)

type pathID int

const (
	pathRelay pathID = iota
	pathDirect
)

func (p pathID) String() string {
	if p == pathDirect {
		return "direct"
	}
	return "relay"
}

const (
	probeTimeout = time.Second
	minProbes    = 10 // 窗口内至少多少个已结束的探测才做判断
)

type probe struct {
	ts    int64 // 发送时刻 ns，0=空
	acked bool
	rtt   time.Duration
}

type pathStat struct {
	ring []probe
	next int
}

type summary struct {
	total, acked int
	rtt          time.Duration // 中位数，抗偶发尖刺
}

func (s summary) loss() float64 {
	if s.total == 0 {
		return 0
	}
	return 1 - float64(s.acked)/float64(s.total)
}

func (s summary) String() string {
	if s.acked == 0 {
		return fmt.Sprintf("-/%.0f%%", s.loss()*100)
	}
	return fmt.Sprintf("%dms/%.1f%%", s.rtt.Milliseconds(), s.loss()*100)
}

func (ps *pathStat) sent(ts int64) {
	ps.ring[ps.next] = probe{ts: ts}
	ps.next = (ps.next + 1) % len(ps.ring)
}

func (ps *pathStat) ack(ts, now int64) {
	r := time.Duration(now - ts)
	if r < 0 || r > probeTimeout {
		return
	}
	for i := range ps.ring {
		if p := &ps.ring[i]; p.ts == ts {
			if !p.acked {
				p.acked, p.rtt = true, r
			}
			return
		}
	}
}

// sum 统计 span 内已结束（发出超过 probeTimeout）的探测
func (ps *pathStat) sum(now int64, span time.Duration, tmp []time.Duration) summary {
	var s summary
	rtts := tmp[:0]
	for _, p := range ps.ring {
		if p.ts == 0 {
			continue
		}
		age := time.Duration(now - p.ts)
		if age < probeTimeout || age > span+probeTimeout {
			continue
		}
		s.total++
		if p.acked {
			s.acked++
			rtts = append(rtts, p.rtt)
		}
	}
	if len(rtts) > 0 {
		sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
		s.rtt = rtts[len(rtts)/2]
	}
	return s
}

// pathMon 比较"直连上行"和"中转上行"，决定上行走哪条。
// 两种探测的回程都走直连下行，RTT/丢包之差就是两条上行之差。
type pathMon struct {
	mu                    sync.Mutex
	win, upHold, downHold time.Duration
	margin                time.Duration
	slack                 float64
	st                    [2]pathStat
	cur                   pathID
	since                 int64 // 切换条件开始持续满足的时刻，0=未满足
	last                  [2]summary
	switches              uint64
	tmp                   []time.Duration
}

func newPathMon(c *config.DirectUp) *pathMon {
	n := c.WindowS*1000/c.ProbeMs + int(probeTimeout/time.Millisecond)/c.ProbeMs + 4
	m := &pathMon{
		win:      time.Duration(c.WindowS) * time.Second,
		upHold:   time.Duration(c.UpHoldS) * time.Second,
		downHold: time.Duration(c.DownHoldS) * time.Second,
		margin:   time.Duration(c.MarginMs) * time.Millisecond,
		slack:    c.LossSlack,
		tmp:      make([]time.Duration, 0, n),
	}
	for i := range m.st {
		m.st[i].ring = make([]probe, n)
	}
	return m
}

func (m *pathMon) sent(p pathID, ts uint64) {
	m.mu.Lock()
	m.st[p].sent(int64(ts))
	m.mu.Unlock()
}

func (m *pathMon) ack(p pathID, ts uint64, now int64) {
	m.mu.Lock()
	m.st[p].ack(int64(ts), now)
	m.mu.Unlock()
}

// eval 每轮探测后调用；需要换路时返回 (新路径, 原因, true)
func (m *pathMon) eval(now int64) (pathID, string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.st[pathRelay].sum(now, m.win, m.tmp)
	d := m.st[pathDirect].sum(now, m.win, m.tmp)
	m.last = [2]summary{r, d}

	if m.cur == pathRelay {
		good := d.total >= minProbes && d.acked > 0 &&
			d.loss() <= r.loss()+m.slack &&
			(r.acked == 0 || d.rtt+m.margin <= r.rtt)
		if m.hold(good, now, m.upHold) {
			return m.to(pathDirect, "direct better")
		}
		return m.cur, "", false
	}

	// 当前走直连：直连探测短时间内全丢而中转正常 → 立即切回
	sd := m.st[pathDirect].sum(now, m.downHold, m.tmp)
	sr := m.st[pathRelay].sum(now, m.downHold, m.tmp)
	if sd.total >= 2 && sd.acked == 0 && sr.acked > 0 {
		return m.to(pathRelay, "direct timeout")
	}
	bad := d.acked == 0 || d.loss() > r.loss()+2*m.slack ||
		(r.acked > 0 && d.rtt+m.margin/2 > r.rtt) // 回切门槛减半，形成滞回
	if m.hold(bad, now, m.downHold) {
		return m.to(pathRelay, "direct worse")
	}
	return m.cur, "", false
}

func (m *pathMon) hold(cond bool, now int64, need time.Duration) bool {
	if !cond {
		m.since = 0
		return false
	}
	if m.since == 0 {
		m.since = now
	}
	return time.Duration(now-m.since) >= need
}

func (m *pathMon) to(p pathID, why string) (pathID, string, bool) {
	m.cur, m.since = p, 0
	m.switches++
	return p, fmt.Sprintf("%s (direct %v, relay %v)", why, m.last[pathDirect], m.last[pathRelay]), true
}

func (m *pathMon) info() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return fmt.Sprintf("up_path=%s direct=%v relay=%v switches=%d",
		m.cur, m.last[pathDirect], m.last[pathRelay], m.switches)
}

// lead 中转上行比直连上行慢多少（两种探测回程相同，RTT 差即单程差）
func (m *pathMon) lead() (time.Duration, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, d := m.last[pathRelay], m.last[pathDirect]
	if r.acked < minProbes/2 || d.acked < minProbes/2 {
		return 0, false
	}
	return r.rtt - d.rtt, true
}
