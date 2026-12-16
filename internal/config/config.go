// Package config 负责配置的读取、默认值和校验。
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// Fec 单方向 FEC 配置；两端必须一致
type Fec struct {
	Data       int     `json:"data"`        // k，1..64，默认 10
	Parity     int     `json:"parity"`      // m，0=关闭，最大 64；自适应时为上限
	TailParity int     `json:"tail_parity"` // 固定模式：未满组至少发几个校验片
	Adaptive   bool    `json:"adaptive"`    // 按对端反馈的丢包自动调整校验片数
	MinParity  int     `json:"min_parity"`  // 自适应：最少校验片数
	Target     float64 `json:"target"`      // 自适应：一组救不回的目标概率，默认 0.002
	FlushMs    int     `json:"flush_ms"`    // 发送端：组未满最多等多久发校验片，默认 5
	HoldMs     int     `json:"hold_ms"`     // 接收端：重排等待上限，默认 30，-1=不重排
}

func (f *Fec) On() bool { return f.Parity > 0 }

func (f *Fec) setDefaults() {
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
	if f.Adaptive && f.Target == 0 {
		f.Target = 0.002
	}
}

func (f *Fec) check(name string) error {
	if !f.On() {
		return nil
	}
	if f.Data < 1 || f.Data > 64 || f.Parity > 64 {
		return fmt.Errorf("%s: data must be 1..64, parity 0..64", name)
	}
	if f.Adaptive {
		if f.MinParity < 0 || f.MinParity > f.Parity {
			return fmt.Errorf("%s: min_parity must be 0..parity", name)
		}
		if f.Target <= 0 || f.Target >= 0.5 {
			return fmt.Errorf("%s: target must be in (0, 0.5)", name)
		}
	}
	return nil
}

func (f *Fec) HoldDur() time.Duration {
	if f.HoldMs < 0 {
		return 0
	}
	return time.Duration(f.HoldMs) * time.Millisecond
}

func (f Fec) String() string {
	if !f.On() {
		return "off"
	}
	if f.Adaptive {
		return fmt.Sprintf("%d+%d(adaptive,min=%d,target=%g,flush=%dms,hold=%dms)",
			f.Data, f.Parity, f.MinParity, f.Target, f.FlushMs, f.HoldMs)
	}
	return fmt.Sprintf("%d+%d(tail=%d,flush=%dms,hold=%dms)",
		f.Data, f.Parity, f.TailParity, f.FlushMs, f.HoldMs)
}

type Config struct {
	Mode string `json:"mode"`
	PSK  string `json:"psk"`
	// client
	Listen          string     `json:"listen"`
	UpRelay         string     `json:"up_relay"`
	UpPorts         string     `json:"up_ports"`
	DownPeer        string     `json:"down_peer"`
	DownPorts       string     `json:"down_ports"`
	HopIntervalS    int        `json:"hop_interval_s"`
	PunchIntervalMs int        `json:"punch_interval_ms"`
	IdleTimeoutS    int        `json:"idle_timeout_s"`
	DeadTimeoutS    int        `json:"dead_timeout_s"`
	DirectUp        DirectUp   `json:"direct_up"`
	RelayLimit      RelayLimit `json:"relay_limit"`
	// server
	UpListen        string `json:"up_listen"`
	DownListen      string `json:"down_listen"`
	Backend         string `json:"backend"`
	MaxSessions     int    `json:"max_sessions"`
	SessionTimeoutS int    `json:"session_timeout_s"`
	ClockSkewS      int    `json:"clock_skew_s"`
	// FEC
	FecUp   Fec `json:"fec_up"`
	FecDown Fec `json:"fec_down"`
}

func (c *Config) setDefaults() {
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
	c.DirectUp.setDefaults()
	c.RelayLimit.setDefaults()
}

// Load 读取、补默认值并校验配置
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(c.PSK) < 16 {
		return nil, errors.New("psk too short (>=16)")
	}
	if c.Mode != "client" && c.Mode != "server" {
		return nil, errors.New("mode must be client or server")
	}
	c.setDefaults()
	if err := c.FecUp.check("fec_up"); err != nil {
		return nil, err
	}
	if err := c.FecDown.check("fec_down"); err != nil {
		return nil, err
	}
	if err := c.DirectUp.check(); err != nil {
		return nil, err
	}
	if err := c.RelayLimit.check(&c.DirectUp); err != nil {
		return nil, err
	}
	return &c, nil
}

// DirectUp 客户端：探测直连上行质量，直连明显更好时上行改走直连（下行一直直连）
type DirectUp struct {
	Enable    bool    `json:"enable"`
	ProbeMs   int     `json:"probe_ms"`    // 两条路径各自的探测间隔，默认 500
	WindowS   int     `json:"window_s"`    // 统计窗口，默认 20
	MarginMs  int     `json:"margin_ms"`   // 直连 RTT 至少比中转低多少才切过去，默认 15
	LossSlack float64 `json:"loss_slack"`  // 直连探测丢包最多比中转高多少，默认 0.03
	UpHoldS   int     `json:"up_hold_s"`   // 持续达标多久才切直连，默认 30
	DownHoldS int     `json:"down_hold_s"` // 持续不达标多久切回中转，默认 3
}

func (d *DirectUp) setDefaults() {
	if !d.Enable {
		return
	}
	if d.ProbeMs == 0 {
		d.ProbeMs = 500
	}
	if d.WindowS == 0 {
		d.WindowS = 20
	}
	if d.MarginMs == 0 {
		d.MarginMs = 15
	}
	if d.LossSlack == 0 {
		d.LossSlack = 0.03
	}
	if d.UpHoldS == 0 {
		d.UpHoldS = 30
	}
	if d.DownHoldS == 0 {
		d.DownHoldS = 3
	}
}

func (d *DirectUp) check() error {
	if !d.Enable {
		return nil
	}
	if d.ProbeMs < 100 || d.ProbeMs > 5000 {
		return errors.New("direct_up: probe_ms must be 100..5000")
	}
	if d.WindowS*1000 < 10*d.ProbeMs {
		return errors.New("direct_up: window_s too short (need >= 10 probes)")
	}
	if d.DownHoldS*1000 < 2*d.ProbeMs {
		return errors.New("direct_up: down_hold_s too short (need >= 2 probes)")
	}
	if d.LossSlack < 0 || d.LossSlack > 0.5 || d.MarginMs < 0 || d.UpHoldS < 0 {
		return errors.New("direct_up: bad loss_slack/margin_ms/up_hold_s")
	}
	return nil
}

// RelayLimit 客户端：中转上行限速；超出部分从直连（下行通道）发出，与中转共用一条 FEC 流
type RelayLimit struct {
	Enable       bool `json:"enable"`
	RateKBps     int  `json:"rate_kBps"`     // 中转可用上行 KB/s（1KB=1024B，含 FEC 和包头），默认 300
	BurstKB      int  `json:"burst_kB"`      // 令牌桶容量，默认 32
	WireOverhead int  `json:"wire_overhead"` // 每包额外计入的 IP+UDP 头：IPv4=28，IPv6=48，默认 28
	Align        bool `json:"align"`         // 溢出包按两路时延差延后发送，减少乱序（需 direct_up）
	AlignMaxMs   int  `json:"align_max_ms"`  // 最多延后多少，默认 150
}

func (r *RelayLimit) setDefaults() {
	if !r.Enable {
		return
	}
	if r.RateKBps == 0 {
		r.RateKBps = 300
	}
	if r.BurstKB == 0 {
		r.BurstKB = 32
	}
	if r.WireOverhead == 0 {
		r.WireOverhead = 28
	}
	if r.AlignMaxMs == 0 {
		r.AlignMaxMs = 150
	}
}

func (r *RelayLimit) check(du *DirectUp) error {
	if !r.Enable {
		return nil
	}
	if r.RateKBps < 8 || r.RateKBps > 1<<20 {
		return errors.New("relay_limit: rate_kBps must be 8..1048576")
	}
	if r.BurstKB < 4 || r.BurstKB > 4096 {
		return errors.New("relay_limit: burst_kB must be 4..4096")
	}
	if r.WireOverhead < 0 || r.WireOverhead > 128 {
		return errors.New("relay_limit: wire_overhead must be 0..128")
	}
	if r.AlignMaxMs < 0 || r.AlignMaxMs > 1000 {
		return errors.New("relay_limit: align_max_ms must be 0..1000")
	}
	if r.Align && !du.Enable {
		return errors.New("relay_limit: align needs direct_up.enable (uses its probes)")
	}
	return nil
}
