package proto

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
)

const (
	fbBody = SidLen + 4 + 2 + 2 + 2 // 18
	FbMin  = fbBody + MacLen        // 34
	FbMax  = FbMin + CtrlMaxPad     // 65

	ResidNone uint16 = 0xFFFF // 本次没有残余丢包样本
	LossNone  uint16 = 0xFFFF // 接收端样本还不够（刚建会话 / 刚换路）
)

// Feedback 接收端回报给发送端的统计
type Feedback struct {
	Seq     uint32 // 单调递增，用于丢弃旧包/重放
	LossPm  uint16 // 平滑后的原始丢包率（千分比）
	ResidPm uint16 // FEC 后仍丢失的比例（千分比），ResidNone=无样本
	RttMs   uint16 // 0=未知（关闭拥塞保护）
}

// BuildFeedback: [sid:8][seq:4][loss:2][resid:2][rtt:2][mac:16][随机填充]
func BuildFeedback(key, label []byte, sid SID, f Feedback) []byte {
	b := make([]byte, FbMin+randPad())
	copy(b[:SidLen], sid[:])
	binary.BigEndian.PutUint32(b[8:12], f.Seq)
	binary.BigEndian.PutUint16(b[12:14], f.LossPm)
	binary.BigEndian.PutUint16(b[14:16], f.ResidPm)
	binary.BigEndian.PutUint16(b[16:18], f.RttMs)
	copy(b[fbBody:FbMin], calcMAC(key, label, b[:fbBody]))
	_, _ = rand.Read(b[FbMin:])
	return b
}

func ParseFeedback(key, label, b []byte) (sid SID, f Feedback, ok bool) {
	if len(b) < FbMin || len(b) > FbMax {
		return
	}
	if !hmac.Equal(calcMAC(key, label, b[:fbBody]), b[fbBody:FbMin]) {
		return
	}
	copy(sid[:], b[:SidLen])
	f = Feedback{
		Seq:     binary.BigEndian.Uint32(b[8:12]),
		LossPm:  binary.BigEndian.Uint16(b[12:14]),
		ResidPm: binary.BigEndian.Uint16(b[14:16]),
		RttMs:   binary.BigEndian.Uint16(b[16:18]),
	}
	return sid, f, true
}
