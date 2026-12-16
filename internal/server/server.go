// Package server 服务端：上行（中转或直连）转给后端，下行直连回客户端。
package server

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hy2shim/internal/config"
	"hy2shim/internal/fec"
	"hy2shim/internal/netutil"
	"hy2shim/internal/proto"
)

const (
	pathRelay  int32 = 0
	pathDirect int32 = 1

	pathDebounce = time.Second            // 换路后这么久内不认回切，挡住旧路径的迟到包
	relayQuiet   = 300 * time.Millisecond // 中转静默这么久后，直连包才算"上行切到直连"
)

func pathName(p int32) string {
	if p == pathDirect {
		return "direct"
	}
	return "relay"
}

type session struct {
	sid        proto.SID
	backend    *net.UDPConn
	downAddr   atomic.Pointer[netip.AddrPort]
	prevAddr   atomic.Pointer[netip.AddrPort] // 上一个下行地址：跳端口过渡期仍接受它的直连上行
	lastTs     uint64                         // 仅 ctrlLoop 访问
	lastPunch  atomic.Int64
	upPkts     atomic.Uint64
	directPkts atomic.Uint64
	downPkts   atomic.Uint64
	upPath     atomic.Int32
	pathAt     atomic.Int64
	downEnc    *fec.Encoder
	upDec      *fec.Decoder
	lastRelay  atomic.Int64
}

func (ss *session) close() {
	ss.backend.Close()
	if ss.downEnc != nil {
		ss.downEnc.Close()
	}
	if ss.upDec != nil {
		ss.upDec.Close()
	}
}

// fromPeer 是否来自该会话经 punch 认证过的下行地址
func (ss *session) fromPeer(a netip.AddrPort) bool {
	if p := ss.downAddr.Load(); p != nil && *p == a {
		return true
	}
	if p := ss.prevAddr.Load(); p != nil && *p == a {
		return true
	}
	return false
}

// notePath 记录上行路径；换路时重置上行丢包统计
func (ss *session) notePath(p int32, now int64) {
	if ss.upPath.Load() == p {
		return
	}
	last := ss.pathAt.Load()
	if last != 0 && now-last < int64(pathDebounce) {
		return
	}
	if !ss.pathAt.CompareAndSwap(last, now) {
		return
	}
	if old := ss.upPath.Swap(p); old == p {
		return
	}
	if ss.upDec != nil {
		ss.upDec.RestartLoss()
	}
	log.Printf("session %x: up path -> %s", ss.sid, pathName(p))
}

func (ss *session) logStats() {
	var b strings.Builder
	fmt.Fprintf(&b, "session %x: up_rx=%d up_direct=%d up_path=%s",
		ss.sid, ss.upPkts.Load(), ss.directPkts.Load(), pathName(ss.upPath.Load()))
	if ss.upDec != nil {
		st := ss.upDec.Stats()
		fmt.Fprintf(&b, " up_rec=%d up_lost=%d up_loss=%.1f%%", st.Recovered, st.Skipped, ss.upDec.Loss()*100)
	}
	fmt.Fprintf(&b, " down=%d", ss.downPkts.Load())
	if ss.downEnc != nil {
		fmt.Fprintf(&b, " down_par=%d", ss.downEnc.ParityPkts())
		if info := ss.downEnc.AdaptInfo(); info != "" {
			fmt.Fprintf(&b, " down_fec=%s", info)
		}
	}
	log.Print(b.String())
}

type server struct {
	cfg      *config.Config
	key      []byte
	upConn   *net.UDPConn
	downConn *net.UDPConn
	backend  *net.UDPAddr
	mu       sync.RWMutex
	sessions map[proto.SID]*session
}

func Run(cfg *config.Config) error {
	s := &server{cfg: cfg, key: []byte(cfg.PSK), sessions: map[proto.SID]*session{}}
	var err error
	if s.backend, err = net.ResolveUDPAddr("udp", cfg.Backend); err != nil {
		return err
	}
	ua, err := net.ResolveUDPAddr("udp", cfg.UpListen)
	if err != nil {
		return err
	}
	da, err := net.ResolveUDPAddr("udp", cfg.DownListen)
	if err != nil {
		return err
	}
	if s.upConn, err = net.ListenUDP("udp", ua); err != nil {
		return err
	}
	if s.downConn, err = net.ListenUDP("udp", da); err != nil {
		return err
	}
	netutil.Tune(s.upConn)
	netutil.Tune(s.downConn)
	log.Printf("server: up=%s down=%s backend=%s fec_up=%v fec_down=%v",
		cfg.UpListen, cfg.DownListen, cfg.Backend, cfg.FecUp, cfg.FecDown)
	go s.upLoop()
	go s.janitor()
	go s.feedbackLoop()
	s.ctrlLoop()
	return nil
}

func (s *server) lookup(sid proto.SID) *session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessions[sid]
}

func (s *server) getOrCreate(sid proto.SID) *session {
	if ss := s.lookup(sid); ss != nil {
		return ss
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ss := s.sessions[sid]; ss != nil {
		return ss
	}
	if len(s.sessions) >= s.cfg.MaxSessions {
		log.Printf("max sessions reached, drop %x", sid)
		return nil
	}
	b, err := net.DialUDP("udp", nil, s.backend)
	if err != nil {
		log.Printf("dial backend: %v", err)
		return nil
	}
	netutil.Tune(b)
	ss := &session{sid: sid, backend: b}
	if s.cfg.FecDown.On() {
		if ss.downEnc, err = fec.NewEncoder(&s.cfg.FecDown, nil, func(p []byte) { s.sendDown(ss, p) }); err != nil {
			log.Printf("fec down: %v", err)
			b.Close()
			return nil
		}
	}
	if s.cfg.FecUp.On() {
		if ss.upDec, err = fec.NewDecoder(&s.cfg.FecUp, func(p []byte) { _, _ = b.Write(p) }); err != nil {
			log.Printf("fec up: %v", err)
			ss.close()
			return nil
		}
	}
	ss.lastPunch.Store(time.Now().UnixNano())
	s.sessions[sid] = ss
	go s.backendLoop(ss)
	log.Printf("session %x: new", sid)
	return ss
}

// ctrlLoop downConn：punch / 直连探测 / 下行反馈 / 直连上行数据
func (s *server) ctrlLoop() {
	buf := make([]byte, proto.BufSize+fec.Overhead)
	for {
		n, from, err := s.downConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		pkt := buf[:n]
		if n >= proto.CtrlMin && n <= proto.FbMax && s.handleCtrl(pkt, from) {
			continue
		}
		s.onDirectData(pkt, from)
	}
}

func (s *server) handleCtrl(pkt []byte, from netip.AddrPort) bool {
	sid, ts, idx := proto.MatchCtrl(s.key, pkt, proto.LabelPunch, proto.LabelProbeD)
	switch idx {
	case 0:
		s.onPunch(sid, ts, from)
		return true
	case 1:
		// 只回应已认证的下行地址，防止被当反射器
		if ss := s.lookup(sid); ss != nil && ss.fromPeer(from) {
			_, _ = s.downConn.WriteToUDPAddrPort(proto.BuildCtrl(s.key, proto.LabelAckD, sid, ts), from)
		}
		return true
	}
	if sid, fb, ok := proto.ParseFeedback(s.key, proto.LabelFbDown, pkt); ok {
		if ss := s.lookup(sid); ss != nil && ss.downEnc != nil {
			ss.downEnc.OnFeedback(fb)
		}
		return true
	}
	return false
}

func (s *server) onPunch(sid proto.SID, ts uint64, from netip.AddrPort) {
	now := time.Now().UnixNano()
	skew := int64(s.cfg.ClockSkewS) * 1e9
	if d := now - int64(ts); d > skew || d < -skew {
		log.Printf("session %x: clock skew too large (%v), check NTP", sid, time.Duration(d))
		return
	}
	ss := s.getOrCreate(sid)
	if ss == nil || ts <= ss.lastTs {
		return
	}
	ss.lastTs = ts
	ss.lastPunch.Store(now)
	if old := ss.downAddr.Load(); old == nil || *old != from {
		f := from
		ss.prevAddr.Store(old)
		ss.downAddr.Store(&f)
		log.Printf("session %x: down -> %s", sid, from)
	}
	_, _ = s.downConn.WriteToUDPAddrPort(proto.BuildCtrl(s.key, proto.LabelPong, sid, ts), from)
}

// onDirectData 直连上行：[sid][payload]，必须来自已认证的下行地址
func (s *server) onDirectData(pkt []byte, from netip.AddrPort) {
	if len(pkt) <= proto.SidLen {
		return
	}
	var sid proto.SID
	copy(sid[:], pkt[:proto.SidLen])
	ss := s.lookup(sid)
	if ss == nil || !ss.fromPeer(from) {
		return
	}
	ss.directPkts.Add(1)
	s.upInput(ss, pkt[proto.SidLen:], pathDirect)
}

// upLoop upConn：中转探测 / 中转上行数据
func (s *server) upLoop() {
	buf := make([]byte, proto.BufSize+fec.Overhead)
	for {
		n, _, err := s.upConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		pkt := buf[:n]
		if n >= proto.CtrlMin && n <= proto.CtrlMax {
			if sid, ts, idx := proto.MatchCtrl(s.key, pkt, proto.LabelProbeR); idx == 0 {
				if ss := s.lookup(sid); ss != nil {
					s.sendDown(ss, proto.BuildCtrl(s.key, proto.LabelAckR, sid, ts))
				}
				continue
			}
		}
		if n <= proto.SidLen {
			continue
		}
		var sid proto.SID
		copy(sid[:], pkt[:proto.SidLen])
		ss := s.lookup(sid)
		if ss == nil {
			continue
		}
		s.upInput(ss, pkt[proto.SidLen:], pathRelay)
	}
}

// upInput 混合上行（中转满载 + 溢出直连）时中转一直有包，算作 relay，不重置统计；
// 只有中转静默 relayQuiet 后仍有直连包，才认定客户端切到了纯直连
func (s *server) upInput(ss *session, p []byte, path int32) {
	now := time.Now().UnixNano()
	if path == pathRelay {
		ss.lastRelay.Store(now)
		ss.notePath(pathRelay, now)
	} else if now-ss.lastRelay.Load() > int64(relayQuiet) {
		ss.notePath(pathDirect, now)
	}
	ss.upPkts.Add(1)
	if ss.upDec != nil {
		ss.upDec.Input(p)
		return
	}
	_, _ = ss.backend.Write(p)
}

// feedbackLoop 定期把上行接收情况经下行直连回报给客户端
func (s *server) feedbackLoop() {
	if !s.cfg.FecUp.On() || !s.cfg.FecUp.Adaptive {
		return
	}
	t := time.NewTicker(fec.FeedbackInterval)
	defer t.Stop()
	var list []*session
	for range t.C {
		list = list[:0]
		s.mu.RLock()
		for _, ss := range s.sessions {
			if ss.upDec != nil {
				list = append(list, ss)
			}
		}
		s.mu.RUnlock()
		for _, ss := range list {
			fb := ss.upDec.Report(0) // 服务端测不到上行 RTT
			s.sendDown(ss, proto.BuildFeedback(s.key, proto.LabelFbUp, ss.sid, fb))
		}
	}
}

func (s *server) sendDown(ss *session, p []byte) bool {
	ap := ss.downAddr.Load()
	if ap == nil {
		return false
	}
	_, _ = s.downConn.WriteToUDPAddrPort(p, *ap)
	return true
}

func (s *server) backendLoop(ss *session) {
	buf := make([]byte, proto.BufSize)
	for {
		n, err := ss.backend.Read(buf)
		if err != nil {
			if netutil.IsClosed(err) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		ss.downPkts.Add(1)
		if ss.downEnc != nil {
			ss.downEnc.Write(buf[:n])
			continue
		}
		s.sendDown(ss, buf[:n])
	}
}

func (s *server) janitor() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	tick := 0
	for range t.C {
		tick++
		now := time.Now().UnixNano()
		to := int64(s.cfg.SessionTimeoutS) * 1e9
		s.mu.Lock()
		for sid, ss := range s.sessions {
			if now-ss.lastPunch.Load() > to {
				ss.close()
				delete(s.sessions, sid)
				log.Printf("session %x: expired", sid)
				continue
			}
			if tick%6 == 0 {
				ss.logStats()
			}
		}
		s.mu.Unlock()
	}
}
