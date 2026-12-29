//go:build linux

package poc

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"unsafe"
)

const soOriginalDst = 80

// OriginalDst reads SO_ORIGINAL_DST from a socket accepted after iptables REDIRECT.
func OriginalDst(c net.Conn) (net.TCPAddr, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return net.TCPAddr{}, errors.New("not a TCP connection")
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return net.TCPAddr{}, err
	}
	var (
		result net.TCPAddr
		opErr  error
	)
	ctlErr := raw.Control(func(fd uintptr) {
		var sa [16]byte
		size := uint32(len(sa))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.SOL_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&sa[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if errno != 0 {
			opErr = errno
			return
		}
		if size < 8 {
			opErr = errors.New("short sockaddr_in")
			return
		}
		result = net.TCPAddr{
			IP:   net.IPv4(sa[4], sa[5], sa[6], sa[7]),
			Port: int(binary.BigEndian.Uint16(sa[2:4])),
		}
	})
	if ctlErr != nil {
		return net.TCPAddr{}, ctlErr
	}
	if opErr != nil {
		return net.TCPAddr{}, opErr
	}
	return result, nil
}
