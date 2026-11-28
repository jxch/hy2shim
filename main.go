// hy2shim: Hysteria2 上行经中转、下行直连的 UDP shim（支持端口跳跃）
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
        macLen       = 16
        ctrlMin      = sidLen + 8 + macLen // 32
        ctrlMaxPad   = 31
        bufSize      = 4096
        maxPending   = 64
        sockBuf      = 8 << 20
        candTimeout  = 5 * time.Second // 候选下行确认超时
        downDrain    = 5 * time.Second // 旧下行保留时间
        upCloseDelay = 2 * time.Second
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
        UpPorts         string `json:"up_ports"`   // 例 "20000-20999"，空=只用 up_relay 的端口
        DownPeer        string `json:"down_peer"`
        DownPorts       string `json:"down_ports"` // 例 "21000-21999"，空=只用 down_peer 的端口
        HopIntervalS    int    `json:"hop_interval_s"` // 0=不跳；实际间隔在 0.7x~1.3x 之间随机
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

type cSession struct {
        sid      [sidLen]byte
        src      *net.UDPAddr
        up       atomic.Pointer[net.UDPConn]
        down     atomic.Pointer[net.UDPConn] // 当前生效的下行
        cand     atomic.Pointer[net.UDPConn] // 跳跃中、待确认的下行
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
}

type client struct {
        cfg       *Config
        key       []byte
        ln        *net.UDPConn
        upIP      net.IP
        downIP    net.IP
        upPorts   portRange
        downPorts portRange
        mu        sync.Mutex // 保护 sessions，并串行化 hop/rebind/promote/close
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
        log.Printf("client: listen=%s up=%s:%d-%d down=%s:%d-%d hop=%ds", cfg.Listen,
                c.upIP, c.upPorts.lo, c.upPorts.hi, c.downIP, c.downPorts.lo, c.downPorts.hi, cfg.HopIntervalS)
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

// 硬重建下行（失活时用），调用方需持有 c.mu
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

// 有候选 socket 时只往候选发，避免东京在两个地址之间来回切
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
        // 上行：只发不收，直接替换
        if nu, err := c.dialUp(); err == nil {
                closeLater(s.up.Swap(nu), upCloseDelay)
        }
        // 下行：先建后拆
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

// 候选 socket 收到 pong 后转正
func (c *client) promote(s *cSession, d *net.UDPConn) {
        c.mu.Lock()
        defer c.mu.Unlock()
        if s.closed.Load() || s.cand.Load() != d {
                return
        }
        closeLater(s.down.Swap(d), downDrain) // 先切 down 再清 cand，中间不会有 punch 发到旧 socket
        s.cand.Store(nil)
        s.hops.Add(1)
}

func (c *client) downLoop(s *cSession, d *net.UDPConn) {
        buf := make([]byte, bufSize)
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
                s.downPkts.Add(1)
                _, _ = c.ln.WriteToUDP(p, s.src)
        }
}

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
        s.upPkts.Add(1)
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
        if u := s.up.Load(); u != nil {
                for _, p := range s.pending {
                        _, _ = u.Write(p)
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
                                log.Printf("session %x: up=%d down=%d hops=%d rtt=%v", s.sid,
                                        s.upPkts.Load(), s.downPkts.Load(), s.hops.Load(), time.Duration(s.rtt.Load()))
                        }
                }
                c.mu.Unlock()
        }
}

// ---------- server（与上一版相同） ----------

type sSession struct {
        sid       [sidLen]byte
        backend   *net.UDPConn
        downAddr  atomic.Pointer[netip.AddrPort]
        lastTs    uint64
        lastPunch atomic.Int64
        upPkts    atomic.Uint64
        downPkts  atomic.Uint64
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
        log.Printf("server: up=%s down=%s backend=%s", cfg.UpListen, cfg.DownListen, cfg.Backend)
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
                _, _ = ss.backend.Write(buf[sidLen:n])
        }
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
                ap := ss.downAddr.Load()
                if ap == nil {
                        continue
                }
                ss.downPkts.Add(1)
                _, _ = s.downConn.WriteToUDPAddrPort(buf[:n], *ap)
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
                                delete(s.sessions, sid)
                                log.Printf("session %x: expired", sid)
                                continue
                        }
                        if tick%6 == 0 {
                                log.Printf("session %x: up=%d down=%d", sid, ss.upPkts.Load(), ss.downPkts.Load())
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
