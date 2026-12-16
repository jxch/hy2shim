// hy2shim: Hysteria2 上行/小包回程走中转(带低开销FEC) + 下行大包直连(带FEC与端口跳跃)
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
)

const (
	sidLen       = 8
	upHdrLen     = sidLen + 4 // sid(8) + upGen(4)
	macLen       = 16
	ctrlMin      = sidLen + 8 + macLen // 32
	ctrlMaxPad   = 31
	bufSize      = 4096
	maxPending   = 64
	sockBuf      = 8 << 20
	candTimeout  = 5 * time.Second
	downDrain    = 5 * time.Second
	upCloseDelay = 2 * time.Second

	fecHdrLen    = 7  // groupID(4) + idx(1) + dataShards(1) + parityShards(1)
	maxFECShards = 64 // D + P <= 64
	decWindow    = 64 // 解码滑动窗口大小
)

var (
	labelPunch = []byte("hy2shim/punch/v1")
	labelPong  = []byte("hy2shim/pong/v1")
)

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
	RelayDownBytes  int    `json:"relay_down_bytes"` // <=该字节数的下行回包走中转，默认256，-1禁用

	// 直连下行 FEC (client 和 server 保持一致，默认 10+3，设 -1 禁用)
	FECData    int `json:"fec_data"`
	FECParity  int `json:"fec_parity"`
	FECFlushMs int `json:"fec_flush_ms"`

	// 中转链路双向 FEC (client 和 server 保持一致，默认 16+2，设 -1 禁用)
	RelayFECData    int `json:"relay_fec_data"`
	RelayFECParity  int `json:"relay_fec_parity"`
	RelayFECFlushMs int `json:"relay_fec_flush_ms"`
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
	if c.RelayDownBytes == 0 {
		c.RelayDownBytes = 256
	}
	if c.FECData == 0 {
		c.FECData = 10
	}
	if c.FECParity == 0 {
		c.FECParity = 3
	}
	if c.FECFlushMs == 0 {
		c.FECFlushMs = 10
	}
	if c.RelayFECData == 0 {
		c.RelayFECData = 16
	}
	if c.RelayFECParity == 0 {
		c.RelayFECParity = 2
	}
	if c.RelayFECFlushMs == 0 {
		c.RelayFECFlushMs = 15
	}
}

func (c *Config) fecEnabled() bool {
	return c.FECData > 0 && c.FECParity > 0
}

func (c *Config) relayFECEnabled() bool {
	return c.RelayFECData > 0 && c.RelayFECParity > 0
}

// ---------- GF(2^8) Reed-Solomon FEC (Cauchy 矩阵) ----------

var (
	gfExp    [512]byte
	gfLog    [256]byte
	gfMulTab [256][256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfExp[i+255] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for a := 1; a < 256; a++ {
		for b := 1; b < 256; b++ {
			gfMulTab[a][b] = gfExp[int(gfLog[a])+int(gfLog[b])]
		}
	}
}

func gfInv(a byte) byte {
	return gfExp[255-int(gfLog[a])]
}

func rsCoeff(d, parityIdx, col int) byte {
	return gfInv(byte(d+parityIdx) ^ byte(col))
}

func rsRecover(shards [][]byte, d, p, shardSize int) bool {
	var rows [maxFECShards]int
	n := 0
	allData := true
	for i := 0; i < d; i++ {
		if shards[i] != nil {
			rows[n] = i
			n++
		} else {
			allData = false
		}
	}
	if allData {
		return true
	}
	for i := d; i < d+p && n < d; i++ {
		if shards[i] != nil {
			rows[n] = i
			n++
		}
	}
	if n < d {
		return false
	}

	var mat [maxFECShards][maxFECShards]byte
	var inv [maxFECShards][maxFECShards]byte
	for r := 0; r < d; r++ {
		sr := rows[r]
		if sr < d {
			mat[r][sr] = 1
		} else {
			pi := sr - d
			for c := 0; c < d; c++ {
				mat[r][c] = rsCoeff(d, pi, c)
			}
		}
		inv[r][r] = 1
	}

	for col := 0; col < d; col++ {
		piv := -1
		for r := col; r < d; r++ {
			if mat[r][col] != 0 {
				piv = r
				break
			}
		}
		if piv == -1 {
			return false
		}
		if piv != col {
			mat[col], mat[piv] = mat[piv], mat[col]
			inv[col], inv[piv] = inv[piv], inv[col]
		}
		if mat[col][col] != 1 {
			sc := gfInv(mat[col][col])
			mr := &gfMulTab[sc]
			for j := 0; j < d; j++ {
				mat[col][j] = mr[mat[col][j]]
				inv[col][j] = mr[inv[col][j]]
			}
		}
		for r := 0; r < d; r++ {
			if r == col || mat[r][col] == 0 {
				continue
			}
			mr := &gfMulTab[mat[r][col]]
			for j := 0; j < d; j++ {
				mat[r][j] ^= mr[mat[col][j]]
				inv[r][j] ^= mr[inv[col][j]]
			}
		}
	}

	for m := 0; m < d; m++ {
		if shards[m] != nil {
			continue
		}
		out := make([]byte, shardSize)
		for j := 0; j < d; j++ {
			c := inv[m][j]
			if c == 0 {
				continue
			}
			src := shards[rows[j]]
			lim := len(src)
			if lim > shardSize {
				lim = shardSize
			}
			mr := &gfMulTab[c]
			for k := 0; k < lim; k++ {
				out[k] ^= mr[src[k]]
			}
		}
		shards[m] = out
	}
	return true
}

// 通用 FEC 编码器（prefixLen 用于零拷贝预留 sid / upGen 包头）
type fecEncoder struct {
	mu         sync.Mutex
	prefixLen  int
	sendFn     func(pkt []byte)
	d          int
	p          int
	flushDelay time.Duration

	groupID     uint32
	count       int
	maxShardLen int
	shards      [][]byte
	timer       *time.Timer
	closed      bool
}

func newFECEncoder(prefixLen, d, p int, flushDelay time.Duration, sendFn func([]byte)) *fecEncoder {
	return &fecEncoder{
		prefixLen:  prefixLen,
		sendFn:     sendFn,
		d:          d,
		p:          p,
		flushDelay: flushDelay,
		shards:     make([][]byte, d),
	}
}

func (e *fecEncoder) feed(payload []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}

	// 1. 立即发送原始数据分片，0 缓冲延迟
	off := e.prefixLen
	pkt := make([]byte, off+fecHdrLen+len(payload))
	binary.BigEndian.PutUint32(pkt[off:off+4], e.groupID)
	pkt[off+4] = byte(e.count)
	pkt[off+5] = 0
	pkt[off+6] = 0
	copy(pkt[off+fecHdrLen:], payload)
	e.sendFn(pkt)

	// 2. 缓存 [2B origLen | payload]
	sh := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(sh[0:2], uint16(len(payload)))
	copy(sh[2:], payload)
	e.shards[e.count] = sh
	if len(sh) > e.maxShardLen {
		e.maxShardLen = len(sh)
	}
	e.count++

	if e.count == e.d {
		if e.timer != nil {
			e.timer.Stop()
		}
		e.emitParityLocked()
		return
	}
	if e.count == 1 {
		gid := e.groupID
		if e.timer != nil {
			e.timer.Stop()
		}
		e.timer = time.AfterFunc(e.flushDelay, func() { e.flush(gid) })
	}
}

func (e *fecEncoder) flush(gid uint32) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.count == 0 || e.groupID != gid {
		return
	}
	e.emitParityLocked()
}

func (e *fecEncoder) emitParityLocked() {
	d := e.count
	// 部分块提前刷出时按比例缩减校验包数量，避免稀疏小包浪费带宽
	p := (d*e.p + e.d - 1) / e.d
	if p < 1 {
		p = 1
	} else if p > e.p {
		p = e.p
	}

	off := e.prefixLen
	sz := e.maxShardLen
	pkt := make([]byte, off+fecHdrLen+sz)
	binary.BigEndian.PutUint32(pkt[off:off+4], e.groupID)
	pkt[off+5] = byte(d)
	pkt[off+6] = byte(p)

	for i := 0; i < p; i++ {
		pkt[off+4] = byte(d + i)
		par := pkt[off+fecHdrLen:]
		clear(par)
		for j := 0; j < d; j++ {
			c := rsCoeff(d, i, j)
			mr := &gfMulTab[c]
			src := e.shards[j]
			for k := 0; k < len(src); k++ {
				par[k] ^= mr[src[k]]
			}
		}
		e.sendFn(pkt)
	}

	for j := 0; j < d; j++ {
		e.shards[j] = nil
	}
	e.groupID++
	e.count = 0
	e.maxShardLen = 0
}

func (e *fecEncoder) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	if e.timer != nil {
		e.timer.Stop()
	}
}

// 通用 FEC 解码器
type decSlot struct {
	init      bool
	groupID   uint32
	d         int
	p         int
	shardSize int
	received  int
	done      bool
	shards    [maxFECShards][]byte
	emitted   [maxFECShards]bool
}

type fecDecoder struct {
	mu         sync.Mutex
	hasMax     bool
	maxGroupID uint32
	slots      [decWindow]decSlot
}

func (d *fecDecoder) receive(pkt []byte) (out [][]byte, recov uint64) {
	if len(pkt) < fecHdrLen {
		return nil, 0
	}
	gid := binary.BigEndian.Uint32(pkt[0:4])
	idx := int(pkt[4])
	ds := int(pkt[5])
	ps := int(pkt[6])
	body := pkt[fecHdrLen:]

	d.mu.Lock()
	defer d.mu.Unlock()

	if !d.hasMax {
		d.hasMax = true
		d.maxGroupID = gid
	} else {
		diff := int32(gid - d.maxGroupID)
		if diff <= -decWindow {
			return nil, 0
		}
		if diff > 0 {
			d.maxGroupID = gid
		}
	}

	slot := &d.slots[gid%decWindow]
	if !slot.init || slot.groupID != gid {
		*slot = decSlot{init: true, groupID: gid}
	}
	if slot.done || idx >= maxFECShards {
		return nil, 0
	}

	if ds == 0 {
		if !slot.emitted[idx] {
			slot.emitted[idx] = true
			cp := make([]byte, len(body))
			copy(cp, body)
			out = append(out, cp)
		}
		if slot.shards[idx] == nil {
			sh := make([]byte, 2+len(body))
			binary.BigEndian.PutUint16(sh[0:2], uint16(len(body)))
			copy(sh[2:], body)
			slot.shards[idx] = sh
			slot.received++
			if len(sh) > slot.shardSize {
				slot.shardSize = len(sh)
			}
		}
	} else {
		if ps < 1 || ds+ps > maxFECShards || idx < ds || idx >= ds+ps || len(body) < 2 {
			return nil, 0
		}
		slot.d = ds
		slot.p = ps
		if len(body) > slot.shardSize {
			slot.shardSize = len(body)
		}
		if slot.shards[idx] == nil {
			sh := make([]byte, len(body))
			copy(sh, body)
			slot.shards[idx] = sh
			slot.received++
		}
	}

	if slot.d > 0 {
		allEmitted := true
		for i := 0; i < slot.d; i++ {
			if !slot.emitted[i] {
				allEmitted = false
				break
			}
		}
		if allEmitted {
			slot.done = true
			return out, recov
		}
		if slot.received >= slot.d && rsRecover(slot.shards[:slot.d+slot.p], slot.d, slot.p, slot.shardSize) {
			for i := 0; i < slot.d; i++ {
				if slot.emitted[i] {
					continue
				}
				sh := slot.shards[i]
				if len(sh) >= 2 {
					origLen := int(binary.BigEndian.Uint16(sh[0:2]))
					if 2+origLen <= len(sh) {
						cp := make([]byte, origLen)
						copy(cp, sh[2:2+origLen])
						out = append(out, cp)
						recov++
					}
				}
				slot.emitted[i] = true
			}
			slot.done = true
		}
	}
	return out, recov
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

// ---------- client ----------

type upSock struct {
	conn *net.UDPConn
	gen  uint32
}

type cSession struct {
	sid           [sidLen]byte
	src           *net.UDPAddr
	up            atomic.Pointer[upSock]
	nextUpGen     atomic.Uint32
	upEnc         *fecEncoder
	relayDec      fecDecoder
	down          atomic.Pointer[net.UDPConn]
	cand          atomic.Pointer[net.UDPConn]
	candAt        atomic.Int64
	lastAct       atomic.Int64
	lastPong      atomic.Int64
	rtt           atomic.Int64
	ready         atomic.Bool
	closed        atomic.Bool
	tsMu          sync.Mutex
	lastTs        uint64
	pmu           sync.Mutex
	pending       [][]byte
	dec           fecDecoder
	upPkts        atomic.Uint64
	downPkts      atomic.Uint64
	relayDown     atomic.Uint64
	fecRecov      atomic.Uint64
	relayFECRecov atomic.Uint64
	hops          atomic.Uint64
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
	if s.upEnc != nil {
		s.upEnc.close()
	}
	if u := s.up.Swap(nil); u != nil {
		u.conn.Close()
	}
	for _, p := range []*atomic.Pointer[net.UDPConn]{&s.down, &s.cand} {
		if c := p.Swap(nil); c != nil {
			c.Close()
		}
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
	log.Printf("client: listen=%s up=%s:%d-%d down=%s:%d-%d hop=%ds down_fec=%d+%d relay_fec=%d+%d",
		cfg.Listen, c.upIP, c.upPorts.lo, c.upPorts.hi, c.downIP, c.downPorts.lo, c.downPorts.hi,
		cfg.HopIntervalS, cfg.FECData, cfg.FECParity, cfg.RelayFECData, cfg.RelayFECParity)
	go c.janitor()

	buf := make([]byte, bufSize)
	for {
		n, src, err := c.ln.ReadFromUDP(buf[upHdrLen:])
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
		c.sendUp(s, buf, n)
	}
}

func (c *client) dialUp(s *cSession) (*upSock, error) {
	u, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: c.upIP, Port: c.upPorts.pick()})
	if err != nil {
		return nil, err
	}
	tune(u)
	us := &upSock{conn: u, gen: s.nextUpGen.Add(1)}
	go c.upReadLoop(s, u)
	return us, nil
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
	if c.cfg.relayFECEnabled() {
		s.upEnc = newFECEncoder(upHdrLen, c.cfg.RelayFECData, c.cfg.RelayFECParity,
			time.Duration(c.cfg.RelayFECFlushMs)*time.Millisecond,
			func(pkt []byte) {
				if u := s.up.Load(); u != nil {
					copy(pkt[:sidLen], s.sid[:])
					binary.BigEndian.PutUint32(pkt[sidLen:upHdrLen], u.gen)
					_, _ = u.conn.Write(pkt)
				}
			})
	}
	up, err := c.dialUp(s)
	if err != nil {
		log.Printf("dial up: %v", err)
		if s.upEnc != nil {
			s.upEnc.close()
		}
		return nil
	}
	s.up.Store(up)
	if err := c.rebindDown(s); err != nil {
		log.Printf("dial down: %v", err)
		if s.upEnc != nil {
			s.upEnc.close()
		}
		up.conn.Close()
		return nil
	}
	c.sessions[k] = s
	go c.punchLoop(s)
	go c.hopLoop(s)
	log.Printf("session %x: new, local=%s", s.sid, src)
	return s
}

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
	if nu, err := c.dialUp(s); err == nil {
		if old := s.up.Swap(nu); old != nil {
			closeLater(old.conn, upCloseDelay)
		}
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

func (c *client) upReadLoop(s *cSession, u *net.UDPConn) {
	buf := make([]byte, bufSize)
	relayFEC := c.cfg.relayFECEnabled()
	for {
		n, err := u.Read(buf)
		if err != nil {
			if isClosed(err) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if n <= sidLen {
			continue
		}
		var sid [sidLen]byte
		copy(sid[:], buf[:sidLen])
		if sid != s.sid {
			continue
		}
		if relayFEC {
			pkts, recov := s.relayDec.receive(buf[sidLen:n])
			if recov > 0 {
				s.relayFECRecov.Add(recov)
			}
			for _, pkt := range pkts {
				s.downPkts.Add(1)
				s.relayDown.Add(1)
				_, _ = c.ln.WriteToUDP(pkt, s.src)
			}
			continue
		}
		s.downPkts.Add(1)
		s.relayDown.Add(1)
		_, _ = c.ln.WriteToUDP(buf[sidLen:n], s.src)
	}
}

func (c *client) downLoop(s *cSession, d *net.UDPConn) {
	buf := make([]byte, bufSize)
	fecOn := c.cfg.fecEnabled()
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
		if fecOn {
			pkts, recov := s.dec.receive(p)
			if recov > 0 {
				s.fecRecov.Add(recov)
			}
			for _, pkt := range pkts {
				s.downPkts.Add(1)
				_, _ = c.ln.WriteToUDP(pkt, s.src)
			}
			continue
		}
		s.downPkts.Add(1)
		_, _ = c.ln.WriteToUDP(p, s.src)
	}
}

// buf 预留了前 upHdrLen 字节，有效负载在 buf[upHdrLen : upHdrLen+n]
func (c *client) sendUp(s *cSession, buf []byte, n int) {
	payload := buf[upHdrLen : upHdrLen+n]
	if !s.ready.Load() {
		s.pmu.Lock()
		if !s.ready.Load() {
			if len(s.pending) < maxPending {
				s.pending = append(s.pending, append([]byte(nil), payload...))
			}
			s.pmu.Unlock()
			return
		}
		s.pmu.Unlock()
	}
	s.upPkts.Add(1)
	if s.upEnc != nil {
		s.upEnc.feed(payload)
		return
	}
	if u := s.up.Load(); u != nil {
		copy(buf[:sidLen], s.sid[:])
		binary.BigEndian.PutUint32(buf[sidLen:upHdrLen], u.gen)
		_, _ = u.conn.Write(buf[:upHdrLen+n])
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
	for _, payload := range s.pending {
		if s.upEnc != nil {
			s.upEnc.feed(payload)
		} else if u := s.up.Load(); u != nil {
			pkt := make([]byte, upHdrLen+len(payload))
			copy(pkt[:sidLen], s.sid[:])
			binary.BigEndian.PutUint32(pkt[sidLen:upHdrLen], u.gen)
			copy(pkt[upHdrLen:], payload)
			_, _ = u.conn.Write(pkt)
		}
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
				log.Printf("session %x: up=%d down=%d(relay=%d fec_rec=%d relay_fec_rec=%d) hops=%d rtt=%v", s.sid,
					s.upPkts.Load(), s.downPkts.Load(), s.relayDown.Load(), s.fecRecov.Load(),
					s.relayFECRecov.Load(), s.hops.Load(), time.Duration(s.rtt.Load()))
			}
		}
		c.mu.Unlock()
	}
}

// ---------- server ----------

type sSession struct {
	sid        [sidLen]byte
	backend    *net.UDPConn
	downAddr   atomic.Pointer[netip.AddrPort]
	upAddr     atomic.Pointer[netip.AddrPort]
	upMu       sync.Mutex
	upGen      uint32
	upCur      netip.AddrPort
	upDec      *fecDecoder
	downFEC    *fecEncoder
	relayFEC   *fecEncoder
	lastTs     uint64
	lastPunch  atomic.Int64
	upPkts     atomic.Uint64
	upFECRecov atomic.Uint64
	downPkts   atomic.Uint64
	relayDown  atomic.Uint64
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
	log.Printf("server: up=%s down=%s backend=%s relay_down<=%dB down_fec=%d+%d(%dms) relay_fec=%d+%d(%dms)",
		cfg.UpListen, cfg.DownListen, cfg.Backend, cfg.RelayDownBytes,
		cfg.FECData, cfg.FECParity, cfg.FECFlushMs,
		cfg.RelayFECData, cfg.RelayFECParity, cfg.RelayFECFlushMs)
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
	if s.cfg.fecEnabled() {
		ss.downFEC = newFECEncoder(0, s.cfg.FECData, s.cfg.FECParity,
			time.Duration(s.cfg.FECFlushMs)*time.Millisecond,
			func(pkt []byte) {
				if ap := ss.downAddr.Load(); ap != nil {
					_, _ = s.downConn.WriteToUDPAddrPort(pkt, *ap)
				}
			})
	}
	if s.cfg.relayFECEnabled() {
		ss.upDec = &fecDecoder{}
		ss.relayFEC = newFECEncoder(sidLen, s.cfg.RelayFECData, s.cfg.RelayFECParity,
			time.Duration(s.cfg.RelayFECFlushMs)*time.Millisecond,
			func(pkt []byte) {
				if uap := ss.upAddr.Load(); uap != nil {
					copy(pkt[:sidLen], ss.sid[:])
					_, _ = s.upConn.WriteToUDPAddrPort(pkt, *uap)
				}
			})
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
	buf := make([]byte, bufSize)
	for {
		n, from, err := s.upConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if n <= upHdrLen {
			continue
		}
		var sid [sidLen]byte
		copy(sid[:], buf[:sidLen])
		upGen := binary.BigEndian.Uint32(buf[sidLen:upHdrLen])

		s.mu.RLock()
		ss := s.sessions[sid]
		s.mu.RUnlock()
		if ss == nil {
			continue
		}

		ss.upMu.Lock()
		if upGen >= ss.upGen && (upGen > ss.upGen || ss.upCur != from) {
			ss.upGen = upGen
			ss.upCur = from
			f := from
			ss.upAddr.Store(&f)
		}
		ss.upMu.Unlock()

		ss.upPkts.Add(1)
		if ss.upDec != nil {
			pkts, recov := ss.upDec.receive(buf[upHdrLen:n])
			if recov > 0 {
				ss.upFECRecov.Add(recov)
			}
			for _, pkt := range pkts {
				_, _ = ss.backend.Write(pkt)
			}
			continue
		}
		_, _ = ss.backend.Write(buf[upHdrLen:n])
	}
}

func (s *server) backendLoop(ss *sSession) {
	buf := make([]byte, bufSize)
	for {
		n, err := ss.backend.Read(buf[sidLen:])
		if err != nil {
			if isClosed(err) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		// 小包（如 QUIC ACK、控制/握手包）经中转返回
		if s.cfg.RelayDownBytes > 0 && n <= s.cfg.RelayDownBytes {
			if uap := ss.upAddr.Load(); uap != nil {
				ss.downPkts.Add(1)
				ss.relayDown.Add(1)
				if ss.relayFEC != nil {
					ss.relayFEC.feed(buf[sidLen : sidLen+n])
				} else {
					copy(buf[:sidLen], ss.sid[:])
					_, _ = s.upConn.WriteToUDPAddrPort(buf[:sidLen+n], *uap)
				}
				continue
			}
		}

		ap := ss.downAddr.Load()
		if ap == nil {
			continue
		}
		ss.downPkts.Add(1)
		if ss.downFEC != nil {
			ss.downFEC.feed(buf[sidLen : sidLen+n])
		} else {
			_, _ = s.downConn.WriteToUDPAddrPort(buf[sidLen:sidLen+n], *ap)
		}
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
				ss.backend.Close()
				if ss.downFEC != nil {
					ss.downFEC.close()
				}
				if ss.relayFEC != nil {
					ss.relayFEC.close()
				}
				delete(s.sessions, sid)
				log.Printf("session %x: expired", sid)
				continue
			}
			if tick%6 == 0 {
				log.Printf("session %x: up=%d(fec_rec=%d) down=%d(relay=%d)", sid,
					ss.upPkts.Load(), ss.upFECRecov.Load(), ss.downPkts.Load(), ss.relayDown.Load())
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
	if cfg.fecEnabled() && cfg.FECData+cfg.FECParity > maxFECShards {
		log.Fatalf("fec_data + fec_parity must <= %d", maxFECShards)
	}
	if cfg.relayFECEnabled() && cfg.RelayFECData+cfg.RelayFECParity > maxFECShards {
		log.Fatalf("relay_fec_data + relay_fec_parity must <= %d", maxFECShards)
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
