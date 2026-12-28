//go:build linux

package relay

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"
)

const soOriginalDst = 80 // SOL_IP (0), SO_ORIGINAL_DST (80) on Linux IPv4 netfilter

type rawSockaddrIn struct {
	Family uint16
	Port   [2]byte
	Addr   [4]byte
	Zero   [8]byte
}

func getOriginalDst(conn *net.TCPConn) (net.IP, int) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil, 0
	}
	var addr rawSockaddrIn
	var sockErr error
	err = rawConn.Control(func(fd uintptr) {
		addrLen := uint32(unsafe.Sizeof(addr))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.IPPROTO_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&addr)),
			uintptr(unsafe.Pointer(&addrLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	})
	if err != nil || sockErr != nil || addr.Family != syscall.AF_INET {
		return nil, 0
	}
	port := int(binary.BigEndian.Uint16(addr.Port[:]))
	ip := net.IPv4(addr.Addr[0], addr.Addr[1], addr.Addr[2], addr.Addr[3])
	return ip, port
}
