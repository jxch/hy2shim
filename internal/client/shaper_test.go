package client

import (
	"testing"
	"time"
)

func TestBucket(t *testing.T) {
	b := newBucket(1000, 500) // 1000 B/s，容量 500
	b.last = 0
	if !b.take(300, 0) || b.take(300, 0) {
		t.Fatal("burst accounting wrong")
	}
	if !b.take(300, int64(200*time.Millisecond)) { // 200+200=400 >= 300
		t.Fatal("refill wrong")
	}
	if b.take(200, int64(200*time.Millisecond)) {
		t.Fatal("overdraft allowed")
	}
}

func TestDelayerOrder(t *testing.T) {
	q := newDelayer()
	q.push([]byte{1}, 20*time.Millisecond)
	q.push([]byte{2}, 0) // Δ 变小，也不能插队
	a, b := <-q.ch, <-q.ch
	if a.pkt[0] != 1 || b.pkt[0] != 2 || b.at < a.at {
		t.Fatal("FIFO order broken")
	}
	q.close()
}
