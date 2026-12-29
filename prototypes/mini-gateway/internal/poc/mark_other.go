//go:build !linux

package poc

import "net"

func SetMark(*net.Dialer, int) error { return nil }
