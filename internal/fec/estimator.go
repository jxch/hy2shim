package fec

import (
	"math"
	"time"

	"hy2shim/internal/proto"
)

const (
	estMinWin   = 100     // 原始丢包：每窗口至少多少样本才更新
	estResidWin = 500     // 残余丢包：每窗口至少多少样本
	estMaxGap   = 256     // 一次跳号最多计入多少丢失，避免一次断流把估计顶满
	estLoSpan   = 1 << 20 // 统计起点最多落后 hi 这么多，防止 int32 比较溢出
)

// lossEst 按数据片序号统计丢包；所有方法都在 Decoder.mu 下调用
type lossEst struct {
	has              bool
	lo, hi           uint32 // 本轮统计起点 / 已见的最大数据序号
	exp, got         int    // 原始丢包窗口
	rexp, rgot, rrec int    // 残余丢包窗口
	ewma             float64
	warm             bool
	seq              uint32
}

// reset 序号跳变：重新对齐，保留平滑值
func (e *lossEst) reset() { e.has = false }

// restart 换路：丢弃旧路径的全部统计；反馈序号保持递增
func (e *lossEst) restart() { *e = lossEst{seq: e.seq} }

func (e *lossEst) before(seq uint32) bool { return e.has && int32(seq-e.lo) < 0 }

// onData 每个去重后的数据片调用一次
func (e *lossEst) onData(seq uint32) {
	if !e.has {
		e.has, e.lo, e.hi = true, seq, seq
		e.got++
		e.rgot++
		e.exp++
		e.rexp++
		return
	}
	if e.before(seq) {
		return // 统计起点之前的迟到包（换路前在途的）
	}
	e.got++
	e.rgot++
	d := int32(seq - e.hi)
	if d <= 0 {
		return // 晚到的包：跳号时已计入期望
	}
	e.hi = seq
	if e.hi-e.lo > estLoSpan {
		e.lo = e.hi - estLoSpan
	}
	if d > estMaxGap {
		d = estMaxGap
	}
	e.exp += int(d)
	e.rexp += int(d)
}

func (e *lossEst) onRecovered(seq uint32) {
	if !e.before(seq) {
		e.rrec++
	}
}

func (e *lossEst) report(rtt time.Duration) proto.Feedback {
	if e.exp >= estMinWin {
		p := lostRatio(e.got, e.exp)
		switch {
		case !e.warm:
			e.ewma, e.warm = p, true
		case p > e.ewma:
			e.ewma = 0.5*e.ewma + 0.5*p // 变差：快速跟上
		default:
			e.ewma = 0.9*e.ewma + 0.1*p // 变好：慢慢降
		}
		e.exp, e.got = 0, 0
	}
	loss := proto.LossNone
	if e.warm {
		loss = permille(e.ewma)
	}
	resid := proto.ResidNone
	if e.rexp >= estResidWin {
		resid = permille(lostRatio(e.rgot+e.rrec, e.rexp))
		e.rexp, e.rgot, e.rrec = 0, 0, 0
	}
	e.seq++
	ms := rtt.Milliseconds()
	if ms < 0 {
		ms = 0
	} else if ms > 65535 {
		ms = 65535
	}
	return proto.Feedback{Seq: e.seq, LossPm: loss, ResidPm: resid, RttMs: uint16(ms)}
}

func lostRatio(got, exp int) float64 {
	if exp <= 0 || got >= exp {
		return 0
	}
	return 1 - float64(got)/float64(exp)
}

func permille(x float64) uint16 {
	return uint16(math.Min(math.Round(x*1000), 1000))
}
