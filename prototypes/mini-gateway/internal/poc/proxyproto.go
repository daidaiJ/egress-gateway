package poc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

var proxyV2Sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

const (
	TLVIdentity    byte = 0xE0
	maxProxyHeader      = 16 * 1024
	maxIdentityLen      = 8 * 1024
)

type TLV struct {
	Type  byte
	Value []byte
}

type ProxyInfo struct {
	Src  net.TCPAddr
	Dst  net.TCPAddr
	TLVs map[byte][]byte
}

func WriteProxyV2(w io.Writer, src, dst net.TCPAddr, tlvs []TLV) error {
	srcIP := src.IP.To4()
	dstIP := dst.IP.To4()
	if srcIP == nil || dstIP == nil {
		return errors.New("only IPv4 PROXY v2 is supported")
	}
	tlvLen := 0
	for _, t := range tlvs {
		if len(t.Value) > 65535 {
			return errors.New("tlv too large")
		}
		tlvLen += 3 + len(t.Value)
	}
	addrLen := 12
	payloadLen := addrLen + tlvLen
	if 16+payloadLen > maxProxyHeader {
		return errors.New("proxy header exceeds limit")
	}

	buf := make([]byte, 0, 16+payloadLen)
	buf = append(buf, proxyV2Sig...)
	buf = append(buf, 0x21, 0x11) // version 2 / PROXY, AF_INET / STREAM
	buf = binary.BigEndian.AppendUint16(buf, uint16(payloadLen))
	buf = append(buf, srcIP...)
	buf = append(buf, dstIP...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(src.Port))
	buf = binary.BigEndian.AppendUint16(buf, uint16(dst.Port))
	for _, t := range tlvs {
		buf = append(buf, t.Type)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(t.Value)))
		buf = append(buf, t.Value...)
	}
	_, err := w.Write(buf)
	return err
}

func ReadProxyV2(r io.Reader) (*ProxyInfo, error) {
	head := make([]byte, 16)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, fmt.Errorf("read proxy header: %w", err)
	}
	if string(head[:12]) != string(proxyV2Sig) {
		return nil, errors.New("bad proxy v2 signature")
	}
	if head[12]>>4 != 2 || head[12]&0x0F != 1 {
		return nil, errors.New("unsupported proxy v2 command")
	}
	if head[13] != 0x11 {
		return nil, fmt.Errorf("unsupported proxy address family/protocol 0x%02x", head[13])
	}
	payloadLen := int(binary.BigEndian.Uint16(head[14:16]))
	if payloadLen < 12 || 16+payloadLen > maxProxyHeader {
		return nil, errors.New("proxy header length out of bounds")
	}
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, fmt.Errorf("read proxy payload: %w", err)
	}
	info := &ProxyInfo{
		Src: net.TCPAddr{
			IP:   net.IPv4(payload[0], payload[1], payload[2], payload[3]),
			Port: int(binary.BigEndian.Uint16(payload[8:10])),
		},
		Dst: net.TCPAddr{
			IP:   net.IPv4(payload[4], payload[5], payload[6], payload[7]),
			Port: int(binary.BigEndian.Uint16(payload[10:12])),
		},
		TLVs: make(map[byte][]byte),
	}
	for i := 12; i < len(payload); {
		if i+3 > len(payload) {
			return nil, errors.New("truncated proxy tlv header")
		}
		t := payload[i]
		n := int(binary.BigEndian.Uint16(payload[i+1 : i+3]))
		i += 3
		if i+n > len(payload) {
			return nil, errors.New("truncated proxy tlv value")
		}
		if _, exists := info.TLVs[t]; exists {
			return nil, errors.New("duplicate proxy tlv")
		}
		info.TLVs[t] = payload[i : i+n]
		i += n
	}
	return info, nil
}
