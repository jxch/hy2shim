package client

import (
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hy2shim/internal/fec"
	"hy2shim/internal/proto"
)

type session struct {
	sid      proto.SID
	src      *net.UDPAddr
	up       atomic.Pointer[net.UDPConn]
	down     atomic.Pointer[net.UDPConn]
	cand     atomic.Pointer[net.UDPConn]
	candAt   atomic.Int64
	lastAct  atomic.Int64
	lastPong atomic.Int64
	rtt      atomic.Int64
	ready    atomic.Bool
	closed   atomic.Bool
	direct   atomic.Bool // 上行当前走直连
	tsMu     sync.Mutex
	lastTs   uint64
	pmu      sync.Mutex
	pending  [][]byte
	upPkts   atomic.Uint64
	downPkts atomic.Uint64
	hops     atomic.Uint64
	upEnc    *fec.Encoder
	downDec  *fec.Decoder
	mon      *pathMon     // nil = 未开启 direct_up
	dly      *delayer     // nil = 未开启 align
	alignNs  atomic.Int64 // 溢出包当前延后多久
	ovfPkts  atomic.Uint64
	wirePkts atomic.Uint64
}

func (s *session) nextTs() uint64 {
	s.tsMu.Lock()
	defer s.tsMu.Unlock()
	t := uint64(time.Now().UnixNano())
	if t <= s.lastTs {
		t = s.lastTs + 1
	}
	s.lastTs = t
	return t
}

// upConn 上行数据用的 socket：直连时走 down socket（与下行同一五元组），否则走中转
//func (s *session) upConn() *net.UDPConn {
//	if s.direct.Load() {
//		if d := s.down.Load(); d != nil {
//			return d
//		}
//	}
//	return s.up.Load()
//}

// close 调用方需持有 client.mu
func (s *session) close() {
	s.closed.Store(true)
	for _, p := range []*atomic.Pointer[net.UDPConn]{&s.up, &s.down, &s.cand} {
		if c := p.Swap(nil); c != nil {
			c.Close()
		}
	}
	if s.upEnc != nil {
		s.upEnc.Close()
	}
	if s.downDec != nil {
		s.downDec.Close()
	}
	if s.dly != nil {
		s.dly.close()
	}
}

func (s *session) logStats() {
	var b strings.Builder
	var st fec.Stats
	fmt.Fprintf(&b, "session %x: up=%d", s.sid, s.upPkts.Load())
	if s.upEnc != nil {
		fmt.Fprintf(&b, " up_par=%d", s.upEnc.ParityPkts())
	}
	fmt.Fprintf(&b, " down=%d", s.downPkts.Load())
	if s.downDec != nil {
		st = s.downDec.Stats()
		fmt.Fprintf(&b, " down_rec=%d down_lost=%d", st.Recovered, st.Skipped)
	}
	fmt.Fprintf(&b, " hops=%d rtt=%v", s.hops.Load(), time.Duration(s.rtt.Load()))
	if s.downDec != nil {
		fmt.Fprintf(&b, " down_rx=%d down_loss=%.1f%%", st.Rx, s.downDec.Loss()*100)
	}
	if s.upEnc != nil {
		if info := s.upEnc.AdaptInfo(); info != "" {
			fmt.Fprintf(&b, " up_fec=%s", info)
		}
	}
	if ovf := s.ovfPkts.Load(); ovf > 0 || s.dly != nil {
		w := s.wirePkts.Load()
		pct := 0.0
		if w > 0 {
			pct = float64(ovf) * 100 / float64(w)
		}
		fmt.Fprintf(&b, " up_ovf=%d(%.1f%%) align=%v", ovf, pct, time.Duration(s.alignNs.Load()))
	}
	if s.mon != nil {
		b.WriteString(" " + s.mon.info())
	}
	log.Print(b.String())
}
