// Package client 客户端：本地监听 → 上行经中转（或自动切直连）→ 下行直连。
package client

import (
	"crypto/rand"
	"log"
	mrand "math/rand"
	"net"
	"sync"
	"time"

	"hy2shim/internal/config"
	"hy2shim/internal/fec"
	"hy2shim/internal/netutil"
	"hy2shim/internal/proto"
)

const (
	maxPending   = 64
	candTimeout  = 5 * time.Second
	downDrain    = 5 * time.Second
	upCloseDelay = 2 * time.Second
)

type client struct {
	cfg       *config.Config
	key       []byte
	ln        *net.UDPConn
	upIP      net.IP
	downIP    net.IP
	upPorts   netutil.PortRange
	downPorts netutil.PortRange
	mu        sync.Mutex
	sessions  map[string]*session
	bucket    *bucket // nil = 中转不限速
}

func Run(cfg *config.Config) error {
	c := &client{cfg: cfg, key: []byte(cfg.PSK), sessions: map[string]*session{}}
	ua, err := net.ResolveUDPAddr("udp", cfg.UpRelay)
	if err != nil {
		return err
	}
	da, err := net.ResolveUDPAddr("udp", cfg.DownPeer)
	if err != nil {
		return err
	}
	c.upIP, c.downIP = ua.IP, da.IP
	if c.upPorts, err = netutil.ParsePorts(cfg.UpPorts, ua.Port); err != nil {
		return err
	}
	if c.downPorts, err = netutil.ParsePorts(cfg.DownPorts, da.Port); err != nil {
		return err
	}
	la, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		return err
	}
	if c.ln, err = net.ListenUDP("udp", la); err != nil {
		return err
	}
	netutil.Tune(c.ln)
	if rl := cfg.RelayLimit; rl.Enable {
		c.bucket = newBucket(rl.RateKBps*1024, rl.BurstKB*1024)
		log.Printf("client: relay limit %d KB/s burst %d KB, overflow -> direct, align=%v",
			rl.RateKBps, rl.BurstKB, rl.Align)
	}
	log.Printf("client: listen=%s up=%s:%d-%d down=%s:%d-%d hop=%ds fec_up=%v fec_down=%v direct_up=%v",
		cfg.Listen, c.upIP, c.upPorts.Lo, c.upPorts.Hi, c.downIP, c.downPorts.Lo, c.downPorts.Hi,
		cfg.HopIntervalS, cfg.FecUp, cfg.FecDown, cfg.DirectUp.Enable)
	go c.janitor()
	go c.feedbackLoop()

	buf := make([]byte, proto.BufSize)
	for {
		n, src, err := c.ln.ReadFromUDP(buf[proto.SidLen:])
		if err != nil {
			log.Printf("listen read: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		s := c.get(src)
		if s == nil {
			continue
		}
		s.lastAct.Store(time.Now().UnixNano())
		copy(buf[:proto.SidLen], s.sid[:])
		c.sendUp(s, buf[:proto.SidLen+n])
	}
}

func (c *client) dialUp() (*net.UDPConn, error) {
	u, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: c.upIP, Port: c.upPorts.Pick()})
	if err == nil {
		netutil.Tune(u)
	}
	return u, err
}

func (c *client) dialDown() (*net.UDPConn, error) {
	d, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: c.downIP, Port: c.downPorts.Pick()})
	if err == nil {
		netutil.Tune(d)
	}
	return d, err
}

func (c *client) get(src *net.UDPAddr) *session {
	k := src.String()
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.sessions[k]; ok {
		return s
	}
	now := time.Now().UnixNano()
	s := &session{src: src}
	s.lastAct.Store(now)
	s.lastPong.Store(now)
	if _, err := rand.Read(s.sid[:]); err != nil {
		return nil
	}
	var err error
	if c.cfg.FecUp.On() {
		s.upEnc, err = fec.NewEncoder(&c.cfg.FecUp, s.sid[:], func(b []byte) { c.sendWire(s, b) })
		if err != nil {
			log.Printf("fec up: %v", err)
			return nil
		}
	}
	if c.cfg.FecDown.On() {
		s.downDec, err = fec.NewDecoder(&c.cfg.FecDown, func(p []byte) {
			s.downPkts.Add(1)
			_, _ = c.ln.WriteToUDP(p, s.src)
		})
		if err != nil {
			log.Printf("fec down: %v", err)
			s.close()
			return nil
		}
	}
	if c.cfg.DirectUp.Enable {
		s.mon = newPathMon(&c.cfg.DirectUp)
	}
	if c.cfg.RelayLimit.Enable && c.cfg.RelayLimit.Align {
		s.dly = newDelayer()
		go s.dly.run(func() *net.UDPConn { return s.down.Load() })
	}
	up, err := c.dialUp()
	if err != nil {
		log.Printf("dial up: %v", err)
		s.close()
		return nil
	}
	s.up.Store(up)
	if err := c.rebindDown(s); err != nil {
		log.Printf("dial down: %v", err)
		s.close()
		return nil
	}
	c.sessions[k] = s
	go c.punchLoop(s)
	go c.hopLoop(s)
	if s.mon != nil {
		go c.probeLoop(s)
	}
	log.Printf("session %x: new, local=%s", s.sid, src)
	return s
}

// rebindDown 调用方需持有 c.mu
func (c *client) rebindDown(s *session) error {
	d, err := c.dialDown()
	if err != nil {
		return err
	}
	if cd := s.cand.Swap(nil); cd != nil {
		cd.Close()
	}
	if old := s.down.Swap(d); old != nil {
		old.Close()
	}
	go c.downLoop(s, d)
	c.punch(s)
	return nil
}

func (c *client) punch(s *session) {
	d := s.cand.Load()
	if d == nil {
		d = s.down.Load()
	}
	if d != nil {
		_, _ = d.Write(proto.BuildCtrl(c.key, proto.LabelPunch, s.sid, s.nextTs()))
	}
}

func (c *client) punchLoop(s *session) {
	iv := time.Duration(c.cfg.PunchIntervalMs) * time.Millisecond
	for !s.closed.Load() {
		if cd := s.cand.Load(); cd != nil && time.Since(time.Unix(0, s.candAt.Load())) > candTimeout {
			c.mu.Lock()
			if s.cand.CompareAndSwap(cd, nil) {
				cd.Close()
				log.Printf("session %x: hop failed, staying on old down socket", s.sid)
			}
			c.mu.Unlock()
		}
		c.punch(s)
		healthy := s.ready.Load() && s.cand.Load() == nil &&
			time.Since(time.Unix(0, s.lastPong.Load())) < 2*iv
		if healthy {
			time.Sleep(iv)
		} else {
			time.Sleep(500 * time.Millisecond)
		}
	}
}

// probeLoop 两条上行路径各发一个探测，然后判定是否换路
func (c *client) probeLoop(s *session) {
	t := time.NewTicker(time.Duration(c.cfg.DirectUp.ProbeMs) * time.Millisecond)
	defer t.Stop()
	for range t.C {
		if s.closed.Load() {
			return
		}
		if !s.ready.Load() {
			continue
		}
		if d := s.down.Load(); d != nil {
			ts := s.nextTs()
			s.mon.sent(pathDirect, ts)
			_, _ = d.Write(proto.BuildCtrl(c.key, proto.LabelProbeD, s.sid, ts))
		}
		if u := s.up.Load(); u != nil {
			ts := s.nextTs()
			s.mon.sent(pathRelay, ts)
			_, _ = u.Write(proto.BuildCtrl(c.key, proto.LabelProbeR, s.sid, ts))
		}
		if p, why, ok := s.mon.eval(time.Now().UnixNano()); ok {
			c.setPath(s, p, why)
		}
		if s.dly != nil {
			c.updateAlign(s)
		}
	}
}

func (c *client) setPath(s *session, p pathID, why string) {
	if s.upEnc != nil {
		s.upEnc.SwitchPath(int(p))
	}
	s.direct.Store(p == pathDirect)
	log.Printf("session %x: up path -> %s: %s", s.sid, p, why)
}

func (c *client) hopLoop(s *session) {
	base := time.Duration(c.cfg.HopIntervalS) * time.Second
	if base <= 0 {
		return
	}
	for {
		time.Sleep(base*7/10 + time.Duration(mrand.Int63n(int64(base*6/10)+1)))
		if s.closed.Load() {
			return
		}
		c.hop(s)
	}
}

func (c *client) hop(s *session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.closed.Load() {
		return
	}
	if nu, err := c.dialUp(); err == nil {
		netutil.CloseLater(s.up.Swap(nu), upCloseDelay)
	}
	if !s.ready.Load() || s.cand.Load() != nil {
		return
	}
	nd, err := c.dialDown()
	if err != nil {
		return
	}
	s.candAt.Store(time.Now().UnixNano())
	s.cand.Store(nd)
	go c.downLoop(s, nd)
	c.punch(s)
}

func (c *client) promote(s *session, d *net.UDPConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.closed.Load() || s.cand.Load() != d {
		return
	}
	netutil.CloseLater(s.down.Swap(d), downDrain)
	s.cand.Store(nil)
	s.hops.Add(1)
}

func (c *client) downLoop(s *session, d *net.UDPConn) {
	buf := make([]byte, proto.BufSize+fec.Overhead)
	for {
		n, err := d.Read(buf)
		if err != nil {
			if netutil.IsClosed(err) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		p := buf[:n]
		if n >= proto.CtrlMin && n <= proto.FbMax && c.handleCtrl(s, d, p) {
			continue
		}
		if s.downDec != nil {
			s.downDec.Input(p)
			continue
		}
		s.downPkts.Add(1)
		_, _ = c.ln.WriteToUDP(p, s.src)
	}
}

// handleCtrl 识别 pong / 探测回应 / 上行反馈；不是控制包返回 false
func (c *client) handleCtrl(s *session, d *net.UDPConn, p []byte) bool {
	sid, ts, idx := proto.MatchCtrl(c.key, p, proto.LabelPong, proto.LabelAckD, proto.LabelAckR)
	if idx >= 0 {
		if sid != s.sid {
			return true
		}
		now := time.Now().UnixNano()
		switch idx {
		case 0:
			s.lastPong.Store(now)
			s.rtt.Store(now - int64(ts))
			if s.cand.Load() == d {
				c.promote(s, d)
			}
			c.markReady(s)
		case 1:
			if s.mon != nil {
				s.mon.ack(pathDirect, ts, now)
			}
		case 2:
			if s.mon != nil {
				s.mon.ack(pathRelay, ts, now)
			}
		}
		return true
	}
	if sid, fb, ok := proto.ParseFeedback(c.key, proto.LabelFbUp, p); ok && sid == s.sid {
		if s.upEnc != nil {
			s.upEnc.OnFeedback(fb)
		}
		return true
	}
	return false
}

// feedbackLoop 定期把下行接收情况回报给服务端（走直连 down socket）
func (c *client) feedbackLoop() {
	if !c.cfg.FecDown.On() || !c.cfg.FecDown.Adaptive {
		return
	}
	type item struct {
		conn *net.UDPConn
		pkt  []byte
	}
	t := time.NewTicker(fec.FeedbackInterval)
	defer t.Stop()
	var batch []item
	for range t.C {
		batch = batch[:0]
		c.mu.Lock()
		for _, s := range c.sessions {
			if s.downDec == nil || !s.ready.Load() {
				continue
			}
			d := s.down.Load()
			if d == nil {
				continue
			}
			fb := s.downDec.Report(time.Duration(s.rtt.Load()))
			batch = append(batch, item{d, proto.BuildFeedback(c.key, proto.LabelFbDown, s.sid, fb)})
		}
		c.mu.Unlock()
		for _, it := range batch {
			_, _ = it.conn.Write(it.pkt)
		}
	}
}

// sendUp p = [sid][payload]
func (c *client) sendUp(s *session, p []byte) {
	if !s.ready.Load() {
		s.pmu.Lock()
		if !s.ready.Load() {
			if len(s.pending) < maxPending {
				s.pending = append(s.pending, append([]byte(nil), p...))
			}
			s.pmu.Unlock()
			return
		}
		s.pmu.Unlock()
	}
	c.writeUp(s, p)
}

func (c *client) writeUp(s *session, p []byte) {
	s.upPkts.Add(1)
	if s.upEnc != nil {
		s.upEnc.Write(p[proto.SidLen:])
		return
	}
	c.sendWire(s, p)
}

// sendWire 所有上行线上包（数据/校验片）的唯一出口：
// 直连模式 → 直连；否则先走中转，中转令牌不够 → 溢出到直连
func (c *client) sendWire(s *session, b []byte) {
	s.wirePkts.Add(1)
	d := s.down.Load()
	if s.direct.Load() && d != nil {
		_, _ = d.Write(b)
		return
	}
	if c.bucket == nil || d == nil ||
		c.bucket.take(len(b)+c.cfg.RelayLimit.WireOverhead, time.Now().UnixNano()) {
		if u := s.up.Load(); u != nil {
			_, _ = u.Write(b)
		}
		return
	}
	s.ovfPkts.Add(1)
	if s.dly != nil {
		if dl := time.Duration(s.alignNs.Load()); dl > 0 && s.dly.push(b, dl) {
			return
		}
	}
	_, _ = d.Write(b)
}

// updateAlign 溢出包延后 = 中转比直连慢的部分（限幅；直连更慢时不延后）
func (c *client) updateAlign(s *session) {
	lim := time.Duration(c.cfg.RelayLimit.AlignMaxMs) * time.Millisecond
	lead, ok := s.mon.lead()
	switch {
	case !ok || lead < 2*time.Millisecond:
		lead = 0
	case lead > lim:
		lead = lim
	}
	s.alignNs.Store(int64(lead))
}

func (c *client) markReady(s *session) {
	if s.ready.Load() {
		return
	}
	s.pmu.Lock()
	defer s.pmu.Unlock()
	if s.ready.Load() {
		return
	}
	for _, p := range s.pending {
		c.writeUp(s, p)
	}
	s.pending = nil
	s.ready.Store(true)
	log.Printf("session %x: ready, rtt=%v", s.sid, time.Duration(s.rtt.Load()))
}

func (c *client) janitor() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	tick := 0
	for range t.C {
		tick++
		now := time.Now().UnixNano()
		idle := int64(c.cfg.IdleTimeoutS) * 1e9
		dead := int64(c.cfg.DeadTimeoutS) * 1e9
		c.mu.Lock()
		for k, s := range c.sessions {
			if now-s.lastAct.Load() > idle {
				s.close()
				delete(c.sessions, k)
				log.Printf("session %x: closed (idle)", s.sid)
				continue
			}
			if now-s.lastPong.Load() > dead {
				log.Printf("session %x: no pong for %ds, rebinding down socket", s.sid, c.cfg.DeadTimeoutS)
				_ = c.rebindDown(s)
				s.lastPong.Store(now)
			}
			if tick%12 == 0 {
				s.logStats()
			}
		}
		c.mu.Unlock()
	}
}
