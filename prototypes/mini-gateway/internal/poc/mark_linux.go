//go:build linux

package poc

import (
	"fmt"
	"net"
	"syscall"
)

// SetMark sets SO_MARK on sockets created by the dialer so the redirector's
// own outbound connection bypasses the pod's REDIRECT rules.
func SetMark(d *net.Dialer, mark int) error {
	d.Control = func(network, address string, c syscall.RawConn) error {
		var opErr error
		if err := c.Control(func(fd uintptr) {
			opErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
		}); err != nil {
			return err
		}
		if opErr != nil {
			return fmt.Errorf("set SO_MARK=%d: %w", mark, opErr)
		}
		return nil
	}
	return nil
}
