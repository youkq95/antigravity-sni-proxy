//go:build !linux

package relay

import "net"

func getOriginalDst(_ *net.TCPConn) (net.IP, int) {
	return nil, 0
}
