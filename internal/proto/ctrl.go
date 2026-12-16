// Package proto 定义线上包格式：控制包（punch/pong/probe/ack）与 FEC 反馈包。
package proto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
)

const (
	SidLen     = 8
	MacLen     = 16
	CtrlMin    = SidLen + 8 + MacLen // 32
	CtrlMaxPad = 31
	CtrlMax    = CtrlMin + CtrlMaxPad
	BufSize    = 4096
)

var (
	LabelPunch  = []byte("hy2shim/punch/v1")
	LabelPong   = []byte("hy2shim/pong/v1")
	LabelFbDown = []byte("hy2shim/fb-down/v1")      // client→server：下行接收情况
	LabelFbUp   = []byte("hy2shim/fb-up/v1")        // server→client：上行接收情况
	LabelProbeD = []byte("hy2shim/probe-direct/v1") // client→server downConn：直连上行探测
	LabelProbeR = []byte("hy2shim/probe-relay/v1")  // client→中转→server upConn：中转上行探测
	LabelAckD   = []byte("hy2shim/ack-direct/v1")   // server→client：回应 ProbeD
	LabelAckR   = []byte("hy2shim/ack-relay/v1")    // server→client：回应 ProbeR
)

type SID [SidLen]byte

func calcMAC(key, label []byte, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(label)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)[:MacLen]
}

func randPad() int {
	var r [1]byte
	_, _ = rand.Read(r[:])
	return int(r[0]) % (CtrlMaxPad + 1)
}

// BuildCtrl 控制包: [sid:8][ts:8][mac:16][随机填充 0..31]
func BuildCtrl(key, label []byte, sid SID, ts uint64) []byte {
	b := make([]byte, CtrlMin+randPad())
	copy(b[:SidLen], sid[:])
	binary.BigEndian.PutUint64(b[SidLen:SidLen+8], ts)
	copy(b[SidLen+8:CtrlMin], calcMAC(key, label, b[:SidLen+8]))
	_, _ = rand.Read(b[CtrlMin:])
	return b
}

func ParseCtrl(key, label, b []byte) (SID, uint64, bool) {
	sid, ts, idx := MatchCtrl(key, b, label)
	return sid, ts, idx == 0
}

// MatchCtrl 依次尝试多个 label，返回匹配到的下标；-1 = 都不是
func MatchCtrl(key, b []byte, labels ...[]byte) (sid SID, ts uint64, idx int) {
	idx = -1
	if len(b) < CtrlMin || len(b) > CtrlMax {
		return
	}
	mac := b[SidLen+8 : CtrlMin]
	for i, l := range labels {
		if hmac.Equal(calcMAC(key, l, b[:SidLen+8]), mac) {
			copy(sid[:], b[:SidLen])
			return sid, binary.BigEndian.Uint64(b[SidLen : SidLen+8]), i
		}
	}
	return
}
