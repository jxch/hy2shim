// hy2shim: Hysteria2 上行经中转、下行直连的 UDP shim（端口跳跃 + 双向可选 FEC）
// 用法: hy2shim -c /etc/hy2shim/config.json   (mode: client | server)
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	mrand "math/rand"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/reedsolomon"
)

const (
	sidLen       = 8
	macLen       = 16
	ctrlMin      = sidLen + 8 + macLen // 32
	ctrlMaxPad   = 31
	bufSize      = 4096
	maxPending   = 64
	sockBuf      = 8 << 20
	candTimeout  = 5 * time.Second
	downDrain    = 5 * time.Second
	upCloseDelay = 2 * time.Second

	fecHdr       = 6          // seq/start(4) + idx(1) + n(1)
	fecOver      = fecHdr + 2 // 数据片额外 2 字节长度，与校验片开销一致
	fecMaxGroups = 256
	fecMaxHold   = 4096
	fecResetWin  = 1 << 15
	fecFastGive  = 3 * time.Millisecond // 后续组校验片已到时，放弃空洞前的宽限
)

var (
	labelPunch = []byte("hy2shim/punch/v1")
	labelPong  = []byte("hy2shim/pong/v1")
)

// FecCfg 单方向 FEC 配置；两端必须一致
type FecCfg struct {
	Data       int `json:"data"`        // k，1..64，默认 10
	Parity     int `json:"parity"`      // m，0=关闭，最大 64
	TailParity int `json:"tail_parity"` // 新增：未满组至少发几个校验片
	FlushMs    int `json:"flush_ms"`    // 发送端：组未满最多等多久发校验片，默认 5
	HoldMs     int `json:"hold_ms"`     // 接收端：重排等待上限，默认 30，-1=不重排
}

func (f *FecCfg) on() bool { return f.Parity > 0 }

func (f *FecCfg) setDefaults() {
	if f.Parity <= 0 {
		f.Parity = 0
		return
	}
	if f.Data == 0 {
		f.Data = 10
	}
	if f.FlushMs <= 0 {
		f.FlushMs = 5
	}
	if f.HoldMs == 0 {
		f.HoldMs = 30
	}
}

func (f *FecCfg) check(name string) error {
	if f.on() && (f.Data < 1 || f.Data > 64 || f.Parity > 64) {
		return fmt.Errorf("%s: data must be 1..64, parity 0..64", name)
	}
	return nil
}

func (f *FecCfg) holdDur() time.Duration {
	if f.HoldMs < 0 {
		return 0
	}
	return time.Duration(f.HoldMs) * time.Millisecond
}

func (f FecCfg) String() string {
	if !f.on() {
		return "off"
	}
	return fmt.Sprintf("%d+%d(flush=%dms,hold=%dms)", f.Data, f.Parity, f.FlushMs, f.HoldMs)
}

type Config struct {
	Mode string `json:"mode"`
	PSK  string `json:"psk"`
	// client
	Listen          string `json:"listen"`
	UpRelay         string `json:"up_relay"`
	UpPorts         string `json:"up_ports"`
	DownPeer        string `json:"down_peer"`
	DownPorts       string `json:"down_ports"`
	HopIntervalS    int    `json:"hop_interval_s"`
	PunchIntervalMs int    `json:"punch_interval_ms"`
	IdleTimeoutS    int    `json:"idle_timeout_s"`
	DeadTimeoutS    int    `json:"dead_timeout_s"`
	// server
	UpListen        string `json:"up_listen"`
	DownListen      string `json:"down_listen"`
	Backend         string `json:"backend"`
	MaxSessions     int    `json:"max_sessions"`
	SessionTimeoutS int    `json:"session_timeout_s"`
	ClockSkewS      int    `json:"clock_skew_s"`
	// FEC
	FecUp   FecCfg `json:"fec_up"`
	FecDown FecCfg `json:"fec_down"`
}

func setDefaults(c *Config) {
	if c.PunchIntervalMs == 0 {
		c.PunchIntervalMs = 5000
	}
	if c.IdleTimeoutS == 0 {
		c.IdleTimeoutS = 180
	}
	if c.DeadTimeoutS == 0 {
		c.DeadTimeoutS = 20
	}
	if c.MaxSessions == 0 {
		c.MaxSessions = 256
	}
	if c.SessionTimeoutS == 0 {
		c.SessionTimeoutS = 60
	}
	if c.ClockSkewS == 0 {
		c.ClockSkewS = 300
	}
	c.FecUp.setDefaults()
	c.FecDown.setDefaults()
}

// ---------- 端口范围 ----------

type portRange struct{ lo, hi int }

func parsePorts(s string, def int) (portRange, error) {
	if s == "" {
		return portRange{def, def}, nil
	}
	a, b, found := strings.Cut(s, "-")
	lo, err := strconv.Atoi(strings.TrimSpace(a))
	if err != nil {
		return portRange{}, err
	}
	hi := lo
	if found {
		if hi, err = strconv.Atoi(strings.TrimSpace(b)); err != nil {
			return portRange{}, err
		}
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return portRange{}, fmt.Errorf("bad port range %q", s)
	}
	return portRange{lo, hi}, nil
}

func (r portRange) pick() int { return r.lo + mrand.Intn(r.hi-r.lo+1) }

// ---------- 控制包 ----------

func calcMAC(key, label, sid, ts []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(label)
	h.Write(sid)
	h.Write(ts)
	return h.Sum(nil)[:macLen]
}

func buildCtrl(key, label []byte, sid [sidLen]byte, ts uint64) []byte {
	var r [1]byte
	_, _ = rand.Read(r[:])
	b := make([]byte, ctrlMin+int(r[0])%(ctrlMaxPad+1))
	copy(b[:8], sid[:])
	binary.BigEndian.PutUint64(b[8:16], ts)
	copy(b[16:32], calcMAC(key, label, b[:8], b[8:16]))
	_, _ = rand.Read(b[32:])
	return b
}

func parseCtrl(key, label, b []byte) (sid [sidLen]byte, ts uint64, ok bool) {
	if len(b) < ctrlMin || len(b) > ctrlMin+ctrlMaxPad {
		return
	}
	if !hmac.Equal(calcMAC(key, label, b[:8], b[8:16]), b[16:32]) {
		return
	}
	copy(sid[:], b[:8])
	return sid, binary.BigEndian.Uint64(b[8:16]), true
}

func tune(c *net.UDPConn) {
	_ = c.SetReadBuffer(sockBuf)
	_ = c.SetWriteBuffer(sockBuf)
}

func isClosed(err error) bool { return errors.Is(err, net.ErrClosed) }

func closeLater(c *net.UDPConn, d time.Duration) {
	if c != nil {
		time.AfterFunc(d, func() { c.Close() })
	}
}

// ---------- FEC 编码 ----------
// 数据片: [prefix][seq:4][idx:1][0:1][len:2][payload]
// 校验片: [prefix][start:4][k+j:1][n:1][parity]

type fecEnc struct {
	mu         sync.Mutex
	k, m       int
	rs         reedsolomon.Encoder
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
	tail       int
}

func newFecEnc(f *FecCfg, prefix []byte, send func([]byte)) (*fecEnc, error) {
	rs, err := reedsolomon.New(f.Data, f.Parity)
	if err != nil {
		return nil, err
	}
	k, m := f.Data, f.Parity
	e := &fecEnc{k: k, m: m, rs: rs, pl: len(prefix), send: send,
		flushIv: time.Duration(f.FlushMs) * time.Millisecond,
		shards:  make([][]byte, k+m), view: make([][]byte, k+m), lens: make([]int, k),
		dpkt: make([]byte, len(prefix)+fecOver+bufSize),
		ppkt: make([]byte, len(prefix)+fecOver+bufSize),
		tail: f.TailParity}
	copy(e.dpkt, prefix)
	copy(e.ppkt, prefix)
	for i := range e.shards {
		e.shards[i] = make([]byte, 2+bufSize)
	}
	var r [4]byte
	_, _ = rand.Read(r[:])
	e.seq = binary.BigEndian.Uint32(r[:])
	e.start = e.seq
	e.timer = time.AfterFunc(time.Hour, e.onTimer)
	e.timer.Stop()
	return e, nil
}

// 数据片立即发出，不等组满
func (e *fecEnc) write(p []byte) {
	if len(p) > bufSize {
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
	copy(h[fecOver:], p)
	copy(e.shards[idx], h[fecHdr:fecOver+len(p)])
	e.lens[idx] = len(p)
	if len(p) > e.maxLen {
		e.maxLen = len(p)
	}
	e.n++
	e.seq++
	e.send(e.dpkt[:e.pl+fecOver+len(p)])
	if e.n >= e.k {
		e.flushLocked()
	} else if !e.armed {
		e.armed = true
		e.deadline = time.Now().Add(e.flushIv)
		e.timer.Reset(e.flushIv)
	}
}

func (e *fecEnc) onTimer() {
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

func (e *fecEnc) flushLocked() {
	if e.armed {
		e.armed = false
		e.timer.Stop()
	}
	if e.n == 0 {
		return
	}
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
	if err := e.rs.Encode(e.view); err == nil {
		cnt := (e.m*e.n + e.k - 1) / e.k // 原逻辑：按比例
		if e.n < e.k && cnt < e.tail {   // 新增：没凑满的组，至少 tail 个
			cnt = e.tail
		}
		if cnt > e.m { // 新增：不能超过 parity 总数
			cnt = e.m
		}
		h := e.ppkt[e.pl:]
		for j := 0; j < cnt; j++ {
			binary.BigEndian.PutUint32(h[0:4], e.start)
			h[4], h[5] = byte(e.k+j), byte(e.n)
			copy(h[fecHdr:], e.view[e.k+j])
			e.send(e.ppkt[:e.pl+fecHdr+size])
			e.parPkts.Add(1)
		}
	}
	e.n, e.maxLen, e.start = 0, 0, e.seq
}

func (e *fecEnc) close() {
	e.mu.Lock()
	e.closed = true
	e.timer.Stop()
	e.mu.Unlock()
}

// ---------- FEC 解码 + 重排 ----------

type fecGroup struct {
	n    int // 本组数据片数，-1=未知
	size int
	seen uint64
	have int
	parN int
	data [][]byte
	par  [][]byte
	done bool
}

type fecDec struct {
	mu        sync.Mutex
	k, m      int
	rs        reedsolomon.Encoder
	out       func([]byte)
	groups    map[uint32]*fecGroup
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
	recovered atomic.Uint64
	skipped   atomic.Uint64
	rx        atomic.Uint64
}

func newFecDec(f *FecCfg, out func([]byte)) (*fecDec, error) {
	rs, err := reedsolomon.New(f.Data, f.Parity)
	if err != nil {
		return nil, err
	}
	d := &fecDec{k: f.Data, m: f.Parity, rs: rs, out: out, hold: f.holdDur(),
		groups: map[uint32]*fecGroup{}, rbuf: map[uint32][]byte{}}
	d.timer = time.AfterFunc(time.Hour, d.onTimer)
	d.timer.Stop()
	return d, nil
}

func (d *fecDec) close() {
	d.mu.Lock()
	d.closed = true
	d.timer.Stop()
	d.mu.Unlock()
}

func (d *fecDec) input(p []byte) {
	if len(p) < fecOver {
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
		if int(binary.BigEndian.Uint16(p[6:8])) != len(p)-fecOver {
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
		sh := append([]byte(nil), p[fecHdr:]...)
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
			size := len(p) - fecHdr
			if g.n < 0 {
				g.n, g.size = n, size
			}
			if g.n == n && g.size == size {
				g.par[j] = append([]byte(nil), p[fecHdr:]...)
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

func (d *fecDec) group(start uint32) *fecGroup {
	if g := d.groups[start]; g != nil {
		return g
	}
	g := &fecGroup{n: -1, data: make([][]byte, d.k), par: make([][]byte, d.m)}
	d.groups[start] = g
	d.order = append(d.order, start)
	if len(d.order) > fecMaxGroups {
		delete(d.groups, d.order[0])
		d.order = d.order[1:]
	}
	return g
}

func (d *fecDec) finish(g *fecGroup) {
	g.done = true
	g.data, g.par = nil, nil
}

func (d *fecDec) tryRecover(start uint32, g *fecGroup) {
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
			d.deliver(start+uint32(i), b[2:2+l])
		}
	}
	d.finish(g)
}

func (d *fecDec) checkReset(x uint32) {
	if !d.started {
		return
	}
	if diff := int32(x - d.next); diff > fecResetWin || diff < -fecResetWin {
		d.started, d.parSeen = false, false
		clear(d.rbuf)
		clear(d.groups)
		d.order = d.order[:0]
		d.timer.Stop()
	}
}

func (d *fecDec) deliver(seq uint32, p []byte) {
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
		if len(d.rbuf) > fecMaxHold {
			d.skip()
		}
	}
}

func (d *fecDec) drain() {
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

// 给头部空洞计时；若已知后续组校验片到过，只给短宽限
func (d *fecDec) arm() {
	w := d.hold
	if d.parSeen && int32(d.maxPar-d.next) > 0 && fecFastGive < w {
		w = fecFastGive
	}
	d.deadline = time.Now().Add(w)
	d.timer.Reset(w)
}

func (d *fecDec) tighten() {
	if dl := time.Now().Add(fecFastGive); dl.Before(d.deadline) {
		d.deadline = dl
		d.timer.Reset(fecFastGive)
	}
}

func (d *fecDec) skip() {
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

func (d *fecDec) onTimer() {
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

// ---------- client ----------

type cSession struct {
	sid      [sidLen]byte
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
	tsMu     sync.Mutex
	lastTs   uint64
	pmu      sync.Mutex
	pending  [][]byte
	upPkts   atomic.Uint64
	downPkts atomic.Uint64
	hops     atomic.Uint64
	upEnc    *fecEnc
	downDec  *fecDec
}

type client struct {
	cfg       *Config
	key       []byte
	ln        *net.UDPConn
	upIP      net.IP
	downIP    net.IP
	upPorts   portRange
	downPorts portRange
	mu        sync.Mutex
	sessions  map[string]*cSession
}

func (s *cSession) nextTs() uint64 {
	s.tsMu.Lock()
	defer s.tsMu.Unlock()
	t := uint64(time.Now().UnixNano())
	if t <= s.lastTs {
		t = s.lastTs + 1
	}
	s.lastTs = t
	return t
}

// 调用方需持有 c.mu
func (s *cSession) close() {
	s.closed.Store(true)
	for _, p := range []*atomic.Pointer[net.UDPConn]{&s.up, &s.down, &s.cand} {
		if c := p.Swap(nil); c != nil {
			c.Close()
		}
	}
	if s.upEnc != nil {
		s.upEnc.close()
	}
	if s.downDec != nil {
		s.downDec.close()
	}
}

func runClient(cfg *Config) error {
	c := &client{cfg: cfg, key: []byte(cfg.PSK), sessions: map[string]*cSession{}}
	ua, err := net.ResolveUDPAddr("udp", cfg.UpRelay)
	if err != nil {
		return err
	}
	da, err := net.ResolveUDPAddr("udp", cfg.DownPeer)
	if err != nil {
		return err
	}
	c.upIP, c.downIP = ua.IP, da.IP
	if c.upPorts, err = parsePorts(cfg.UpPorts, ua.Port); err != nil {
		return err
	}
	if c.downPorts, err = parsePorts(cfg.DownPorts, da.Port); err != nil {
		return err
	}
	la, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		return err
	}
	if c.ln, err = net.ListenUDP("udp", la); err != nil {
		return err
	}
	tune(c.ln)
	log.Printf("client: listen=%s up=%s:%d-%d down=%s:%d-%d hop=%ds fec_up=%v fec_down=%v",
		cfg.Listen, c.upIP, c.upPorts.lo, c.upPorts.hi, c.downIP, c.downPorts.lo, c.downPorts.hi,
		cfg.HopIntervalS, cfg.FecUp, cfg.FecDown)
	go c.janitor()

	buf := make([]byte, bufSize)
	for {
		n, src, err := c.ln.ReadFromUDP(buf[sidLen:])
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
		copy(buf[:sidLen], s.sid[:])
		c.sendUp(s, buf[:sidLen+n])
	}
}

func (c *client) dialUp() (*net.UDPConn, error) {
	u, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: c.upIP, Port: c.upPorts.pick()})
	if err == nil {
		tune(u)
	}
	return u, err
}

func (c *client) dialDown() (*net.UDPConn, error) {
	d, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: c.downIP, Port: c.downPorts.pick()})
	if err == nil {
		tune(d)
	}
	return d, err
}

func (c *client) get(src *net.UDPAddr) *cSession {
	k := src.String()
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.sessions[k]; ok {
		return s
	}
	now := time.Now().UnixNano()
	s := &cSession{src: src}
	s.lastAct.Store(now)
	s.lastPong.Store(now)
	if _, err := rand.Read(s.sid[:]); err != nil {
		return nil
	}
	var err error
	if c.cfg.FecUp.on() {
		s.upEnc, err = newFecEnc(&c.cfg.FecUp, s.sid[:], func(b []byte) {
			if u := s.up.Load(); u != nil {
				_, _ = u.Write(b)
			}
		})
		if err != nil {
			log.Printf("fec up: %v", err)
			return nil
		}
	}
	if c.cfg.FecDown.on() {
		s.downDec, err = newFecDec(&c.cfg.FecDown, func(p []byte) {
			s.downPkts.Add(1)
			_, _ = c.ln.WriteToUDP(p, s.src)
		})
		if err != nil {
			log.Printf("fec down: %v", err)
			return nil
		}
	}
	up, err := c.dialUp()
	if err != nil {
		log.Printf("dial up: %v", err)
		return nil
	}
	s.up.Store(up)
	if err := c.rebindDown(s); err != nil {
		log.Printf("dial down: %v", err)
		up.Close()
		return nil
	}
	c.sessions[k] = s
	go c.punchLoop(s)
	go c.hopLoop(s)
	log.Printf("session %x: new, local=%s", s.sid, src)
	return s
}

// 调用方需持有 c.mu
func (c *client) rebindDown(s *cSession) error {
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

func (c *client) punch(s *cSession) {
	d := s.cand.Load()
	if d == nil {
		d = s.down.Load()
	}
	if d != nil {
		_, _ = d.Write(buildCtrl(c.key, labelPunch, s.sid, s.nextTs()))
	}
}

func (c *client) punchLoop(s *cSession) {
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

func (c *client) hopLoop(s *cSession) {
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

func (c *client) hop(s *cSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.closed.Load() {
		return
	}
	if nu, err := c.dialUp(); err == nil {
		closeLater(s.up.Swap(nu), upCloseDelay)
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

func (c *client) promote(s *cSession, d *net.UDPConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.closed.Load() || s.cand.Load() != d {
		return
	}
	closeLater(s.down.Swap(d), downDrain)
	s.cand.Store(nil)
	s.hops.Add(1)
}

func (c *client) downLoop(s *cSession, d *net.UDPConn) {
	buf := make([]byte, bufSize+fecOver)
	for {
		n, err := d.Read(buf)
		if err != nil {
			if isClosed(err) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		p := buf[:n]
		if n >= ctrlMin && n <= ctrlMin+ctrlMaxPad {
			if sid, ts, ok := parseCtrl(c.key, labelPong, p); ok && sid == s.sid {
				now := time.Now().UnixNano()
				s.lastPong.Store(now)
				s.rtt.Store(now - int64(ts))
				if s.cand.Load() == d {
					c.promote(s, d)
				}
				c.markReady(s)
				continue
			}
		}
		if s.downDec != nil {
			s.downDec.input(p)
			continue
		}
		s.downPkts.Add(1)
		_, _ = c.ln.WriteToUDP(p, s.src)
	}
}

// p = [sid][payload]
func (c *client) sendUp(s *cSession, p []byte) {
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

func (c *client) writeUp(s *cSession, p []byte) {
	s.upPkts.Add(1)
	if s.upEnc != nil {
		s.upEnc.write(p[sidLen:])
		return
	}
	if u := s.up.Load(); u != nil {
		_, _ = u.Write(p)
	}
}

func (c *client) markReady(s *cSession) {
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
				var upPar, rec, lost uint64
				if s.upEnc != nil {
					upPar = s.upEnc.parPkts.Load()
				}
				if s.downDec != nil {
					rec, lost = s.downDec.recovered.Load(), s.downDec.skipped.Load()
				}
				log.Printf("session %x: up=%d up_par=%d down=%d down_rec=%d down_lost=%d hops=%d rtt=%v down_rx=%d",
					s.sid, s.upPkts.Load(), upPar, s.downPkts.Load(), rec, lost,
					s.hops.Load(), time.Duration(s.rtt.Load()), s.downDec.rx.Load())
			}
		}
		c.mu.Unlock()
	}
}

// ---------- server ----------

type sSession struct {
	sid       [sidLen]byte
	backend   *net.UDPConn
	downAddr  atomic.Pointer[netip.AddrPort]
	lastTs    uint64
	lastPunch atomic.Int64
	upPkts    atomic.Uint64
	downPkts  atomic.Uint64
	downEnc   *fecEnc
	upDec     *fecDec
}

func (ss *sSession) close() {
	ss.backend.Close()
	if ss.downEnc != nil {
		ss.downEnc.close()
	}
	if ss.upDec != nil {
		ss.upDec.close()
	}
}

type server struct {
	cfg      *Config
	key      []byte
	upConn   *net.UDPConn
	downConn *net.UDPConn
	backend  *net.UDPAddr
	mu       sync.RWMutex
	sessions map[[sidLen]byte]*sSession
}

func runServer(cfg *Config) error {
	s := &server{cfg: cfg, key: []byte(cfg.PSK), sessions: map[[sidLen]byte]*sSession{}}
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
	tune(s.upConn)
	tune(s.downConn)
	log.Printf("server: up=%s down=%s backend=%s fec_up=%v fec_down=%v",
		cfg.UpListen, cfg.DownListen, cfg.Backend, cfg.FecUp, cfg.FecDown)
	go s.upLoop()
	go s.janitor()
	s.ctrlLoop()
	return nil
}

func (s *server) getOrCreate(sid [sidLen]byte) *sSession {
	s.mu.RLock()
	ss := s.sessions[sid]
	s.mu.RUnlock()
	if ss != nil {
		return ss
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ss = s.sessions[sid]; ss != nil {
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
	tune(b)
	ss = &sSession{sid: sid, backend: b}
	if s.cfg.FecDown.on() {
		if ss.downEnc, err = newFecEnc(&s.cfg.FecDown, nil, func(p []byte) { s.sendDown(ss, p) }); err != nil {
			log.Printf("fec down: %v", err)
			b.Close()
			return nil
		}
	}
	if s.cfg.FecUp.on() {
		if ss.upDec, err = newFecDec(&s.cfg.FecUp, func(p []byte) { _, _ = b.Write(p) }); err != nil {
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

func (s *server) ctrlLoop() {
	buf := make([]byte, bufSize)
	skew := int64(s.cfg.ClockSkewS) * 1e9
	for {
		n, from, err := s.downConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		sid, ts, ok := parseCtrl(s.key, labelPunch, buf[:n])
		if !ok {
			continue
		}
		now := time.Now().UnixNano()
		if d := now - int64(ts); d > skew || d < -skew {
			log.Printf("session %x: clock skew too large (%v), check NTP", sid, time.Duration(d))
			continue
		}
		ss := s.getOrCreate(sid)
		if ss == nil || ts <= ss.lastTs {
			continue
		}
		ss.lastTs = ts
		ss.lastPunch.Store(now)
		if old := ss.downAddr.Load(); old == nil || *old != from {
			f := from
			ss.downAddr.Store(&f)
			log.Printf("session %x: down -> %s", sid, from)
		}
		_, _ = s.downConn.WriteToUDPAddrPort(buildCtrl(s.key, labelPong, sid, ts), from)
	}
}

func (s *server) upLoop() {
	buf := make([]byte, bufSize+fecOver)
	for {
		n, _, err := s.upConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if n <= sidLen {
			continue
		}
		var sid [sidLen]byte
		copy(sid[:], buf[:sidLen])
		s.mu.RLock()
		ss := s.sessions[sid]
		s.mu.RUnlock()
		if ss == nil {
			continue
		}
		ss.upPkts.Add(1)
		if ss.upDec != nil {
			ss.upDec.input(buf[sidLen:n])
			continue
		}
		_, _ = ss.backend.Write(buf[sidLen:n])
	}
}

func (s *server) sendDown(ss *sSession, p []byte) bool {
	ap := ss.downAddr.Load()
	if ap == nil {
		return false
	}
	_, _ = s.downConn.WriteToUDPAddrPort(p, *ap)
	return true
}

func (s *server) backendLoop(ss *sSession) {
	buf := make([]byte, bufSize)
	for {
		n, err := ss.backend.Read(buf)
		if err != nil {
			if isClosed(err) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		ss.downPkts.Add(1)
		if ss.downEnc != nil {
			ss.downEnc.write(buf[:n])
			continue
		}
		s.sendDown(ss, buf[:n])
	}
}

func (s *server) janitor() {
	t := time.NewTicker(10 * time.Second)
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
				var rec, lost, dpar uint64
				if ss.upDec != nil {
					rec, lost = ss.upDec.recovered.Load(), ss.upDec.skipped.Load()
				}
				if ss.downEnc != nil {
					dpar = ss.downEnc.parPkts.Load()
				}
				log.Printf("session %x: up_rx=%d up_rec=%d up_lost=%d down=%d down_par=%d",
					sid, ss.upPkts.Load(), rec, lost, ss.downPkts.Load(), dpar)
			}
		}
		s.mu.Unlock()
	}
}

// ---------- main ----------

func main() {
	path := flag.String("c", "/etc/hy2shim/config.json", "config file")
	flag.Parse()
	raw, err := os.ReadFile(*path)
	if err != nil {
		log.Fatal(err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatal(err)
	}
	if len(cfg.PSK) < 16 {
		log.Fatal("psk too short (>=16)")
	}
	setDefaults(&cfg)
	if err := cfg.FecUp.check("fec_up"); err != nil {
		log.Fatal(err)
	}
	if err := cfg.FecDown.check("fec_down"); err != nil {
		log.Fatal(err)
	}
	switch cfg.Mode {
	case "client":
		err = runClient(&cfg)
	case "server":
		err = runServer(&cfg)
	default:
		log.Fatal("mode must be client or server")
	}
	if err != nil {
		log.Fatal(err)
	}
}
