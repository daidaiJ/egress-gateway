//go:build !linux

package poc

import (
	"errors"
	"net"
)

func OriginalDst(net.Conn) (net.TCPAddr, error) {
	return net.TCPAddr{}, errors.New("SO_ORIGINAL_DST is only supported on Linux")
}
