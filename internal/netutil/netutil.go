// Package netutil 端口范围解析与 UDP socket 工具函数。
package netutil

import (
	"errors"
	"fmt"
	mrand "math/rand"
	"net"
	"strconv"
	"strings"
	"time"
)

const SockBuf = 8 << 20

type PortRange struct{ Lo, Hi int }

func ParsePorts(s string, def int) (PortRange, error) {
	if s == "" {
		return PortRange{def, def}, nil
	}
	a, b, found := strings.Cut(s, "-")
	lo, err := strconv.Atoi(strings.TrimSpace(a))
	if err != nil {
		return PortRange{}, err
	}
	hi := lo
	if found {
		if hi, err = strconv.Atoi(strings.TrimSpace(b)); err != nil {
			return PortRange{}, err
		}
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return PortRange{}, fmt.Errorf("bad port range %q", s)
	}
	return PortRange{lo, hi}, nil
}

func (r PortRange) Pick() int { return r.Lo + mrand.Intn(r.Hi-r.Lo+1) }

func Tune(c *net.UDPConn) {
	_ = c.SetReadBuffer(SockBuf)
	_ = c.SetWriteBuffer(SockBuf)
}

func IsClosed(err error) bool { return errors.Is(err, net.ErrClosed) }

func CloseLater(c *net.UDPConn, d time.Duration) {
	if c != nil {
		time.AfterFunc(d, func() { c.Close() })
	}
}
