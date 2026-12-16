// Package fec 分组 Reed-Solomon FEC。
// 发送端：数据片立即发出，组满或超时后补发校验片，校验片数可按反馈自适应。
// 接收端：恢复、重排，并统计丢包生成反馈。
//
// 数据片: [prefix][seq:4][idx:1][0:1][len:2][payload]
// 校验片: [prefix][start:4][k+j:1][n:1][parity]
package fec

import "time"

const (
	hdrLen    = 6          // seq/start(4) + idx(1) + n(1)
	Overhead  = hdrLen + 2 // 数据片额外 2 字节长度，与校验片开销一致
	maxGroups = 256
	maxHold   = 4096
	resetWin  = 1 << 15
	fastGive  = 3 * time.Millisecond // 后续组校验片已到时，放弃空洞前的宽限

	FeedbackInterval = 200 * time.Millisecond
	fbTimeout        = 3 * time.Second // 超过这么久没反馈，发满校验片
)

type Stats struct{ Rx, Recovered, Skipped uint64 }
