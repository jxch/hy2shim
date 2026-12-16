package fec

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/reedsolomon"

	"hy2shim/internal/config"
	"hy2shim/internal/proto"
)

type Encoder struct {
	mu         sync.Mutex
	k, m, tail int
	rs         reedsolomon.Encoder
	ad         *adapter // nil = 固定校验片
	pl         int
	send       func([]byte)
	flushIv    time.Duration
	timer      *time.Timer
	deadline   time.Time
	armed      bool
	closed     bool
	shards     [][]byte
	view       [][]byte
	lens       []int
	n, maxLen  int
	seq, start uint32
	dpkt, ppkt []byte
	parPkts    atomic.Uint64
}

func NewEncoder(f *config.Fec, prefix []byte, send func([]byte)) (*Encoder, error) {
	rs, err := reedsolomon.New(f.Data, f.Parity)
	if err != nil {
		return nil, err
	}
	k, m := f.Data, f.Parity
	e := &Encoder{k: k, m: m, tail: f.TailParity, rs: rs, pl: len(prefix), send: send,
		flushIv: time.Duration(f.FlushMs) * time.Millisecond,
		shards:  make([][]byte, k+m), view: make([][]byte, k+m), lens: make([]int, k),
		dpkt: make([]byte, len(prefix)+Overhead+proto.BufSize),
		ppkt: make([]byte, len(prefix)+Overhead+proto.BufSize)}
	if f.Adaptive {
		e.ad = newAdapter(k, f.MinParity, m, f.Target)
	}
	copy(e.dpkt, prefix)
	copy(e.ppkt, prefix)
	for i := range e.shards {
		e.shards[i] = make([]byte, 2+proto.BufSize)
	}
	var r [4]byte
	_, _ = rand.Read(r[:])
	e.seq = binary.BigEndian.Uint32(r[:])
	e.start = e.seq
	e.timer = time.AfterFunc(time.Hour, e.onTimer)
	e.timer.Stop()
	return e, nil
}

// Write 数据片立即发出，不等组满
func (e *Encoder) Write(p []byte) {
	if len(p) > proto.BufSize {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	idx := e.n
	h := e.dpkt[e.pl:]
	binary.BigEndian.PutUint32(h[0:4], e.seq)
	h[4], h[5] = byte(idx), 0
	binary.BigEndian.PutUint16(h[6:8], uint16(len(p)))
	copy(h[Overhead:], p)
	copy(e.shards[idx], h[hdrLen:Overhead+len(p)])
	e.lens[idx] = len(p)
	if len(p) > e.maxLen {
		e.maxLen = len(p)
	}
	e.n++
	e.seq++
	e.send(e.dpkt[:e.pl+Overhead+len(p)])
	if e.n >= e.k {
		e.flushLocked()
	} else if !e.armed {
		e.armed = true
		e.deadline = time.Now().Add(e.flushIv)
		e.timer.Reset(e.flushIv)
	}
}

func (e *Encoder) onTimer() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || !e.armed {
		return
	}
	if r := time.Until(e.deadline); r > 0 {
		e.timer.Reset(r)
		return
	}
	e.flushLocked()
}

func (e *Encoder) flushLocked() {
	if e.armed {
		e.armed = false
		e.timer.Stop()
	}
	if e.n == 0 {
		return
	}
	if cnt := e.parityCount(); cnt > 0 {
		e.emitParity(cnt)
	}
	e.n, e.maxLen, e.start = 0, 0, e.seq
}

func (e *Encoder) parityCount() int {
	var cnt int
	if e.ad != nil {
		cnt = e.ad.parity(e.n)
	} else {
		cnt = (e.m*e.n + e.k - 1) / e.k // 按比例
		if e.n < e.k && cnt < e.tail {  // 未满组至少 tail 个
			cnt = e.tail
		}
	}
	return min(cnt, e.m)
}

func (e *Encoder) emitParity(cnt int) {
	size := e.maxLen + 2
	for i := 0; i < e.k; i++ {
		b := e.shards[i][:size]
		if i < e.n {
			clear(b[2+e.lens[i]:])
		} else {
			clear(b) // 未满组：虚拟零片
		}
		e.view[i] = b
	}
	for j := 0; j < e.m; j++ {
		e.view[e.k+j] = e.shards[e.k+j][:size]
	}
	if err := e.rs.Encode(e.view); err != nil {
		return
	}
	h := e.ppkt[e.pl:]
	for j := 0; j < cnt; j++ {
		binary.BigEndian.PutUint32(h[0:4], e.start)
		h[4], h[5] = byte(e.k+j), byte(e.n)
		copy(h[hdrLen:], e.view[e.k+j])
		e.send(e.ppkt[:e.pl+hdrLen+size])
		e.parPkts.Add(1)
	}
}

func (e *Encoder) Close() {
	e.mu.Lock()
	e.closed = true
	e.timer.Stop()
	e.mu.Unlock()
}

func (e *Encoder) ParityPkts() uint64 { return e.parPkts.Load() }

// OnFeedback 收到对端反馈；非自适应时忽略
func (e *Encoder) OnFeedback(f proto.Feedback) {
	if e.ad != nil {
		e.ad.onFeedback(f)
	}
}

// AdaptInfo 日志用；非自适应返回 ""
func (e *Encoder) AdaptInfo() string {
	if e.ad == nil {
		return ""
	}
	return e.ad.info()
}

// SwitchPath 上行换路时调用；自适应状态按路径分别记忆
func (e *Encoder) SwitchPath(path int) {
	if e.ad != nil {
		e.ad.switchPath(path)
	}
}
