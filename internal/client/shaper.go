package client

import (
	"net"
	"sync"
	"time"
)

// bucket 中转上行令牌桶，所有会话共用
type bucket struct {
	mu     sync.Mutex
	rate   float64 // 字节/ns
	burst  float64
	tokens float64
	last   int64
}

func newBucket(bytesPerSec, burst int) *bucket {
	return &bucket{
		rate:   float64(bytesPerSec) / 1e9,
		burst:  float64(burst),
		tokens: float64(burst),
		last:   time.Now().UnixNano(),
	}
}

// take 取 n 字节令牌；不够返回 false（不透支）
func (b *bucket) take(n int, now int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now > b.last {
		b.tokens += float64(now-b.last) * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}

const delayQueue = 2048

type delayItem struct {
	at  int64
	pkt []byte
}

// delayer 溢出包延后发送队列（FIFO），让它和中转包大致同时到达
type delayer struct {
	mu   sync.Mutex
	last int64
	ch   chan delayItem
	done chan struct{}
	once sync.Once
}

func newDelayer() *delayer {
	return &delayer{ch: make(chan delayItem, delayQueue), done: make(chan struct{})}
}

// push 复制一份入队；队列满返回 false，调用方直接发送
func (q *delayer) push(b []byte, delay time.Duration) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	at := time.Now().UnixNano() + int64(delay)
	if at < q.last {
		at = q.last // Δ 变小时也不让后来的包插队
	}
	select {
	case q.ch <- delayItem{at, append([]byte(nil), b...)}:
		q.last = at
		return true
	default:
		return false
	}
}

// run 到点后从当前 down socket 发出（跳端口后自动用新 socket）
func (q *delayer) run(conn func() *net.UDPConn) {
	t := time.NewTimer(time.Hour)
	t.Stop()
	for {
		var it delayItem
		select {
		case <-q.done:
			return
		case it = <-q.ch:
		}
		if w := time.Duration(it.at - time.Now().UnixNano()); w > 100*time.Microsecond {
			t.Reset(w)
			select {
			case <-q.done:
				t.Stop()
				return
			case <-t.C:
			}
		}
		if c := conn(); c != nil {
			_, _ = c.Write(it.pkt)
		}
	}
}

func (q *delayer) close() { q.once.Do(func() { close(q.done) }) }
