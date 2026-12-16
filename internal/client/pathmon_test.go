package client

import (
	"testing"
	"time"

	"hy2shim/internal/config"
)

func TestPathMon(t *testing.T) {
	cfg := &config.DirectUp{Enable: true, ProbeMs: 500, WindowS: 20, MarginMs: 15,
		LossSlack: 0.03, UpHoldS: 30, DownHoldS: 3}
	m := newPathMon(cfg)
	now := int64(1e18)
	step := int64(500 * time.Millisecond)
	run := func(sec int, dRtt, rRtt time.Duration, dOK bool) {
		for i := 0; i < sec*2; i++ {
			now += step
			m.sent(pathDirect, uint64(now))
			if dOK {
				m.ack(pathDirect, uint64(now), now+int64(dRtt))
			}
			m.sent(pathRelay, uint64(now+1))
			m.ack(pathRelay, uint64(now+1), now+1+int64(rRtt))
			m.eval(now)
		}
	}
	run(20, 80*time.Millisecond, 80*time.Millisecond, true)
	if m.cur != pathRelay {
		t.Fatal("equal rtt should stay relay")
	}
	run(60, 30*time.Millisecond, 80*time.Millisecond, true)
	if m.cur != pathDirect {
		t.Fatal("direct much faster should switch to direct")
	}
	if l, ok := m.lead(); !ok || l != 50*time.Millisecond {
		t.Fatalf("lead=%v ok=%v, want 50ms", l, ok)
	}
	run(5, 0, 80*time.Millisecond, false)
	if m.cur != pathRelay {
		t.Fatal("direct timeout should fall back to relay")
	}
}
