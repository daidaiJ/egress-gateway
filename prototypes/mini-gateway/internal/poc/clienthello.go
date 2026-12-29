package poc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

const maxClientHelloRecord = 16 * 1024

// PeekClientHello reads the first TLS handshake record and extracts the SNI host name.
// The consumed bytes are returned so the caller can replay them to the inner TLS server.
func PeekClientHello(r io.Reader) (string, []byte, error) {
	head := make([]byte, 5)
	if _, err := io.ReadFull(r, head); err != nil {
		return "", nil, fmt.Errorf("read tls record header: %w", err)
	}
	if head[0] != 0x16 {
		return "", nil, errors.New("not a TLS handshake record")
	}
	if head[1] != 0x03 || head[2] < 0x01 || head[2] > 0x04 {
		return "", nil, fmt.Errorf("unsupported TLS record version %x.%x", head[1], head[2])
	}
	n := int(binary.BigEndian.Uint16(head[3:5]))
	if n < 4 || n > maxClientHelloRecord {
		return "", nil, fmt.Errorf("bad TLS record length %d", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return "", nil, fmt.Errorf("read tls record: %w", err)
	}
	prefix := append(append([]byte(nil), head...), body...)
	if body[0] != 0x01 {
		return "", prefix, errors.New("first handshake message is not ClientHello")
	}
	msgLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if msgLen+4 > len(body) || msgLen < 38 {
		return "", prefix, errors.New("truncated ClientHello")
	}
	b := body[4 : 4+msgLen]
	pos := 2 + 32
	if pos >= len(b) {
		return "", prefix, errors.New("short ClientHello")
	}
	sidLen := int(b[pos])
	pos += 1 + sidLen
	if pos+2 > len(b) {
		return "", prefix, errors.New("bad session id")
	}
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(b) {
		return "", prefix, errors.New("bad cipher suites")
	}
	compLen := int(b[pos])
	pos += 1 + compLen
	if pos > len(b) {
		return "", prefix, errors.New("bad compression methods")
	}
	if pos == len(b) {
		return "", prefix, nil
	}
	if pos+2 > len(b) {
		return "", prefix, errors.New("bad extensions length")
	}
	extLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(b) {
		return "", prefix, errors.New("truncated extensions")
	}
	for pos+4 <= end {
		typ := binary.BigEndian.Uint16(b[pos : pos+2])
		l := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+l > end {
			return "", prefix, errors.New("truncated extension")
		}
		if typ == 0x0000 {
			if l < 5 {
				// No usable server_name entry; treat as absent SNI.
				return "", prefix, nil
			}
			nameType := b[pos+2]
			nameLen := int(binary.BigEndian.Uint16(b[pos+3 : pos+5]))
			if nameType != 0 || 5+nameLen > l || nameLen == 0 {
				return "", prefix, errors.New("bad server_name entry")
			}
			return string(b[pos+5 : pos+5+nameLen]), prefix, nil
		}
		pos += l
	}
	return "", prefix, nil
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
