package fec

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"

	"hy2shim/internal/config"
	"hy2shim/internal/proto"
)

// 每组 10 数据 + 4 校验，每 7 个包丢 1 个（每组丢 2 个数据片），应全部恢复
func TestRoundTrip(t *testing.T) {
	cfg := &config.Fec{Data: 10, Parity: 4, FlushMs: 5, HoldMs: -1}
	var mu sync.Mutex
	got := map[string]bool{}
	dec, err := NewDecoder(cfg, func(p []byte) {
		mu.Lock()
		got[string(p)] = true
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	i := 0
	enc, err := NewEncoder(cfg, nil, func(b []byte) {
		i++
		if i%7 == 3 {
			return
		}
		dec.Input(append([]byte(nil), b...))
	})
	if err != nil {
		t.Fatal(err)
	}
	const total = 1000
	for j := 0; j < total; j++ {
		enc.Write([]byte(fmt.Sprintf("pkt-%d-%s", j, strings.Repeat("x", j%50))))
	}
	enc.Close()
	if len(got) != total {
		t.Fatalf("delivered %d, want %d", len(got), total)
	}
	if r := dec.Stats().Recovered; r != 200 {
		t.Fatalf("recovered %d, want 200", r)
	}
	if f := dec.Report(0); f.LossPm < 190 || f.LossPm > 210 {
		t.Fatalf("loss %d‰, want ~200‰", f.LossPm)
	}
}

func TestLossEstWrap(t *testing.T) {
	var e lossEst
	seq := uint32(math.MaxUint32 - 50) // 覆盖序号回绕
	for i := 0; i < 1000; i++ {
		if i%10 != 0 {
			e.onData(seq)
		}
		seq++
	}
	if f := e.report(0); f.LossPm < 90 || f.LossPm > 110 {
		t.Fatalf("loss %d‰, want ~100‰", f.LossPm)
	}
}

func TestAdapter(t *testing.T) {
	a := newAdapter(10, 1, 8, 0.002)
	if c := a.parity(10); c != 8 {
		t.Fatalf("no feedback: %d, want 8", c)
	}
	a.onFeedback(proto.Feedback{Seq: 1, LossPm: 0, ResidPm: proto.ResidNone})
	low := a.parity(10)
	if low < 1 || low >= 8 {
		t.Fatalf("loss 0: %d", low)
	}
	a.onFeedback(proto.Feedback{Seq: 2, LossPm: 150, ResidPm: proto.ResidNone})
	high := a.parity(10)
	if high <= low {
		t.Fatalf("loss 15%%: %d, should > %d", high, low)
	}
	a.onFeedback(proto.Feedback{Seq: 1, LossPm: 0, ResidPm: proto.ResidNone}) // 旧序号
	if a.parity(10) != high {
		t.Fatal("stale feedback not ignored")
	}
}

func TestNeedParity(t *testing.T) {
	for n := 1; n <= 20; n++ {
		prev := 0
		for p := 0.0; p <= 0.5; p += 0.005 {
			c := needParity(n, p, 0.002, 0, 64)
			if c < prev {
				t.Fatalf("n=%d p=%.3f: %d < %d, not monotonic", n, p, c, prev)
			}
			if c < 64 && binTail(n+c, c, p) >= 0.002 {
				t.Fatalf("n=%d p=%.3f c=%d misses target", n, p, c)
			}
			prev = c
		}
	}
}
