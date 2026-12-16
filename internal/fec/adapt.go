package fec

import (
	"fmt"
	"math"
	"sync"
	"time"

	"hy2shim/internal/proto"
)

const fbMute = 600 * time.Millisecond // 换路后忽略反馈多久（在途的还是旧路径统计）

type pathState struct{ pu, extra float64 }

// adapter 根据反馈的丢包率，为每种组大小 n 预先算好校验片数；按路径分别记忆
type adapter struct {
	mu            sync.Mutex
	k, minP, maxP int
	target        float64
	pu            float64 // 当前用于计算的丢包率，-1=未知（发满）
	extra         float64 // 突发丢包导致 FEC 救不回时追加的余量
	table         []int   // table[n] = 组内 n 个数据片时发几个校验片
	got           bool
	lastFb        time.Time
	lastSeq       uint32
	baseRtt       time.Duration
	path          int
	saved         map[int]pathState
	muteUntil     time.Time
}

func newAdapter(k, minP, maxP int, target float64) *adapter {
	a := &adapter{k: k, minP: minP, maxP: maxP, target: target,
		table: make([]int, k+1), saved: map[int]pathState{}}
	a.table[0] = maxP
	a.rebuild(-1)
	return a
}

func (a *adapter) alive() bool { return a.got && time.Since(a.lastFb) <= fbTimeout }

func (a *adapter) onFeedback(f proto.Feedback) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.got && int32(f.Seq-a.lastSeq) <= 0 {
		return // 旧包、乱序或重放
	}
	now := time.Now()
	a.got, a.lastSeq, a.lastFb = true, f.Seq, now
	if now.Before(a.muteUntil) {
		return // 刚换路，这份统计属于旧路径
	}

	congested := false
	if f.RttMs > 0 {
		rtt := time.Duration(f.RttMs) * time.Millisecond
		if a.baseRtt == 0 || rtt < a.baseRtt {
			a.baseRtt = rtt
		} else {
			a.baseRtt += (rtt - a.baseRtt) / 300 // 基线缓慢跟随，适应换路
		}
		congested = rtt > a.baseRtt*3/2+30*time.Millisecond
	}

	if f.ResidPm != proto.ResidNone {
		resid := float64(f.ResidPm) / 1000
		if !congested && resid > 3*a.target {
			a.extra = math.Min(a.extra+0.01, 0.1) // 丢包成串，追加余量
		} else {
			a.extra = math.Max(a.extra-0.001, 0)
		}
	}

	if f.LossPm == proto.LossNone {
		return // 对端样本不足，维持现状
	}
	p := float64(f.LossPm) / 1000
	pu := p*1.1 + 0.005 + a.extra
	pu = math.Min(math.Round(pu*200)/200, 0.5) // 0.5% 一档，避免频繁重算
	if congested && a.pu >= 0 && pu > a.pu {
		pu = a.pu // 拥塞时只许减不许加
	}
	if pu != a.pu {
		a.rebuild(pu)
	}
}

// switchPath 上行换路：保存当前路径的估计，恢复目标路径上次的估计（没有则发满）
func (a *adapter) switchPath(path int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if path == a.path {
		return
	}
	a.saved[a.path] = pathState{a.pu, a.extra}
	a.path = path
	st, ok := a.saved[path]
	if !ok {
		st = pathState{pu: -1}
	}
	a.extra = st.extra
	a.rebuild(st.pu)
	a.muteUntil = time.Now().Add(fbMute)
}

func (a *adapter) rebuild(pu float64) {
	a.pu = pu
	for n := 1; n <= a.k; n++ {
		if pu < 0 {
			a.table[n] = a.maxP
		} else {
			a.table[n] = needParity(n, pu, a.target, a.minP, a.maxP)
		}
	}
}

// parity 在 Encoder.flushLocked 中调用
func (a *adapter) parity(n int) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.alive() {
		return a.maxP // 没有反馈：保守，发满
	}
	if n > a.k {
		n = a.k
	}
	return a.table[n]
}

func (a *adapter) info() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case !a.alive():
		return fmt.Sprintf("m=%d(no-fb)", a.maxP)
	case a.pu < 0:
		return fmt.Sprintf("m=%d(warmup)", a.table[a.k])
	}
	return fmt.Sprintf("m=%d,pu=%.1f%%", a.table[a.k], a.pu*100)
}

// needParity 最少几个校验片，才能让"一组救不回来"的概率 < target
func needParity(n int, p, target float64, minP, maxP int) int {
	for c := minP; c < maxP; c++ {
		if binTail(n+c, c, p) < target {
			return c
		}
	}
	return maxP
}

// binTail P(X > c)，X ~ Bin(N, p)
func binTail(N, c int, p float64) float64 {
	if p <= 0 {
		return 0
	}
	q := 1 - p
	term := math.Pow(q, float64(N))
	cdf := term
	for i := 1; i <= c; i++ {
		term *= float64(N-i+1) / float64(i) * p / q
		cdf += term
	}
	return math.Max(1-cdf, 0)
}
