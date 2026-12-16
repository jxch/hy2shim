package fec

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/reedsolomon"

	"hy2shim/internal/config"
	"hy2shim/internal/proto"
)

type group struct {
	n    int // 本组数据片数，-1=未知
	size int
	seen uint64
	have int
	parN int
	data [][]byte
	par  [][]byte
	done bool
}

type Decoder struct {
	mu        sync.Mutex
	k, m      int
	rs        reedsolomon.Encoder
	out       func([]byte)
	groups    map[uint32]*group
	order     []uint32
	hold      time.Duration
	started   bool
	next      uint32
	rbuf      map[uint32][]byte
	timer     *time.Timer
	deadline  time.Time
	parSeen   bool
	maxPar    uint32 // 已收到校验片的最新组起点
	closed    bool
	est       lossEst
	recovered atomic.Uint64
	skipped   atomic.Uint64
	rx        atomic.Uint64
}

func NewDecoder(f *config.Fec, out func([]byte)) (*Decoder, error) {
	rs, err := reedsolomon.New(f.Data, f.Parity)
	if err != nil {
		return nil, err
	}
	d := &Decoder{k: f.Data, m: f.Parity, rs: rs, out: out, hold: f.HoldDur(),
		groups: map[uint32]*group{}, rbuf: map[uint32][]byte{}}
	d.timer = time.AfterFunc(time.Hour, d.onTimer)
	d.timer.Stop()
	return d, nil
}

func (d *Decoder) Close() {
	d.mu.Lock()
	d.closed = true
	d.timer.Stop()
	d.mu.Unlock()
}

func (d *Decoder) Stats() Stats {
	return Stats{Rx: d.rx.Load(), Recovered: d.recovered.Load(), Skipped: d.skipped.Load()}
}

// Report 生成一份反馈（每 FeedbackInterval 调一次）
func (d *Decoder) Report(rtt time.Duration) proto.Feedback {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.est.report(rtt)
}

// Loss 平滑后的原始丢包率
func (d *Decoder) Loss() float64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.est.ewma
}

func (d *Decoder) Input(p []byte) {
	if len(p) < Overhead {
		return
	}
	d.rx.Add(1)
	x := binary.BigEndian.Uint32(p[0:4])
	idx, n := int(p[4]), int(p[5])
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	switch {
	case idx < d.k: // 数据片
		if int(binary.BigEndian.Uint16(p[6:8])) != len(p)-Overhead {
			return
		}
		d.checkReset(x)
		start := x - uint32(idx)
		g := d.group(start)
		bit := uint64(1) << uint(idx)
		if g.seen&bit != 0 {
			return
		}
		g.seen |= bit
		d.est.onData(x)
		sh := append([]byte(nil), p[hdrLen:]...)
		if !g.done {
			g.data[idx] = sh
			g.have++
		}
		d.deliver(x, sh[2:])
		d.tryRecover(start, g)
	case idx < d.k+d.m: // 校验片
		if n < 1 || n > d.k {
			return
		}
		d.checkReset(x)
		g := d.group(x)
		j := idx - d.k
		if !g.done && g.par[j] == nil {
			size := len(p) - hdrLen
			if g.n < 0 {
				g.n, g.size = n, size
			}
			if g.n == n && g.size == size {
				g.par[j] = append([]byte(nil), p[hdrLen:]...)
				g.parN++
				d.tryRecover(x, g)
			}
		}
		if !d.parSeen || int32(x-d.maxPar) > 0 {
			d.parSeen, d.maxPar = true, x
		}
		// 后面组的校验片都到了，前面空洞所在组的校验片不会再来了
		if d.hold > 0 && len(d.rbuf) > 0 && int32(x-d.next) > 0 {
			d.tighten()
		}
	}
}

func (d *Decoder) group(start uint32) *group {
	if g := d.groups[start]; g != nil {
		return g
	}
	g := &group{n: -1, data: make([][]byte, d.k), par: make([][]byte, d.m)}
	d.groups[start] = g
	d.order = append(d.order, start)
	if len(d.order) > maxGroups {
		delete(d.groups, d.order[0])
		d.order = d.order[1:]
	}
	return g
}

func (d *Decoder) finish(g *group) {
	g.done = true
	g.data, g.par = nil, nil
}

func (d *Decoder) tryRecover(start uint32, g *group) {
	if g.done || g.n < 0 {
		return
	}
	if g.have >= g.n {
		d.finish(g)
		return
	}
	if g.have+g.parN < g.n {
		return
	}
	sh := make([][]byte, d.k+d.m)
	for i := 0; i < d.k; i++ {
		switch {
		case i >= g.n:
			sh[i] = make([]byte, g.size)
		case g.data[i] != nil:
			if len(g.data[i]) > g.size {
				d.finish(g)
				return
			}
			b := make([]byte, g.size)
			copy(b, g.data[i])
			sh[i] = b
		}
	}
	copy(sh[d.k:], g.par)
	if err := d.rs.ReconstructData(sh); err == nil {
		for i := 0; i < g.n; i++ {
			if g.data[i] != nil {
				continue
			}
			b := sh[i]
			l := int(binary.BigEndian.Uint16(b[:2]))
			if l == 0 || l+2 > len(b) {
				continue
			}
			g.seen |= 1 << uint(i)
			d.recovered.Add(1)
			d.est.onRecovered(start + uint32(i))
			d.deliver(start+uint32(i), b[2:2+l])
		}
	}
	d.finish(g)
}

func (d *Decoder) checkReset(x uint32) {
	if !d.started {
		return
	}
	if diff := int32(x - d.next); diff > resetWin || diff < -resetWin {
		d.started, d.parSeen = false, false
		clear(d.rbuf)
		clear(d.groups)
		d.order = d.order[:0]
		d.timer.Stop()
		d.est.reset()
	}
}

func (d *Decoder) deliver(seq uint32, p []byte) {
	if d.hold <= 0 {
		d.out(p)
		return
	}
	if !d.started {
		d.started, d.next = true, seq
	}
	switch diff := int32(seq - d.next); {
	case diff < 0:
		d.out(p)
	case diff == 0:
		d.out(p)
		d.next++
		d.drain()
	default:
		if _, dup := d.rbuf[seq]; dup {
			return
		}
		d.rbuf[seq] = p
		if len(d.rbuf) == 1 {
			d.arm()
		}
		if len(d.rbuf) > maxHold {
			d.skip()
		}
	}
}

func (d *Decoder) drain() {
	if len(d.rbuf) == 0 {
		return
	}
	for {
		p, ok := d.rbuf[d.next]
		if !ok {
			break
		}
		delete(d.rbuf, d.next)
		d.out(p)
		d.next++
	}
	if len(d.rbuf) == 0 {
		d.timer.Stop()
	} else {
		d.arm()
	}
}

// arm 给头部空洞计时；若已知后续组校验片到过，只给短宽限
func (d *Decoder) arm() {
	w := d.hold
	if d.parSeen && int32(d.maxPar-d.next) > 0 && fastGive < w {
		w = fastGive
	}
	d.deadline = time.Now().Add(w)
	d.timer.Reset(w)
}

func (d *Decoder) tighten() {
	if dl := time.Now().Add(fastGive); dl.Before(d.deadline) {
		d.deadline = dl
		d.timer.Reset(fastGive)
	}
}

func (d *Decoder) skip() {
	var best uint32
	found := false
	for s := range d.rbuf {
		if !found || int32(s-d.next) < int32(best-d.next) {
			best, found = s, true
		}
	}
	if !found {
		return
	}
	d.skipped.Add(uint64(best - d.next))
	d.next = best
	d.drain()
}

func (d *Decoder) onTimer() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || len(d.rbuf) == 0 {
		return
	}
	if r := time.Until(d.deadline); r > 0 {
		d.timer.Reset(r)
		return
	}
	d.skip()
}

// RestartLoss 上行换路：丢掉旧路径的丢包统计
func (d *Decoder) RestartLoss() {
	d.mu.Lock()
	d.est.restart()
	d.mu.Unlock()
}
