package relay

import (
	"encoding/binary"
	"net"
	"strings"
	"time"
)

const (
	maxSniffBytes     = 32768
	maxTLSRecordBytes = 18432
	maxTLSRecords     = 4
)

// SniffTLSSNI peeks up to maxSniffBytes of a TLS ClientHello across up to four
// handshake records (supporting TLS 1.2/1.3, fragmented records, and large
// post-quantum hybrid ClientHellos such as X25519MLKEM768) without terminating
// TLS or mutating the stream. It always returns every byte read from conn so
// callers can replay the exact prefix upstream.
func SniffTLSSNI(conn net.Conn, timeout time.Duration) (string, []byte) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() {
			_ = conn.SetReadDeadline(time.Time{})
		}()
	}

	var buf []byte
	tmp := make([]byte, 4096)
	n, err := conn.Read(tmp)
	if n <= 0 {
		return "", nil
	}
	buf = append(buf, tmp[:n]...)
	// Byte 0 must be TLS Handshake content type (0x16).
	if buf[0] != 0x16 {
		return "", buf
	}

	var handshake []byte
	offset := 0
	for records := 0; records < maxTLSRecords; records++ {
		for len(buf) < offset+5 && len(buf) < maxSniffBytes && err == nil {
			n, err = conn.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
			}
		}
		if len(buf) < offset+5 {
			break
		}
		hdr := buf[offset : offset+5]
		if hdr[0] != 0x16 || hdr[1] != 0x03 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || recLen > maxTLSRecordBytes || offset+5+recLen > maxSniffBytes {
			break
		}
		need := offset + 5 + recLen
		for len(buf) < need && err == nil {
			n, err = conn.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
			}
		}
		if len(buf) < need {
			break
		}
		handshake = append(handshake, buf[offset+5:need]...)
		offset = need

		if len(handshake) >= 4 {
			if handshake[0] != 0x01 {
				return "", buf
			}
			helloLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if len(handshake) >= 4+helloLen {
				return ParseClientHelloSNI(handshake[4 : 4+helloLen]), buf
			}
		}
	}
	if len(handshake) >= 4 && handshake[0] == 0x01 {
		return ParseClientHelloSNI(handshake[4:]), buf
	}
	return "", buf
}

// ParseClientHelloSNI extracts the server_name (extension 0x0000, name_type 0x00)
// from a raw TLS ClientHello message body (starting at legacy_version).
func ParseClientHelloSNI(body []byte) string {
	// 2 bytes legacy_version + 32 bytes random + 1 byte session_id length
	if len(body) < 35 {
		return ""
	}
	p := 34
	sessLen := int(body[p])
	p += 1 + sessLen
	if len(body) < p+2 {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(body[p : p+2]))
	p += 2 + csLen
	if len(body) < p+1 {
		return ""
	}
	compLen := int(body[p])
	p += 1 + compLen
	if len(body) < p+2 {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(body[p : p+2]))
	p += 2
	end := p + extTotal
	if end > len(body) {
		end = len(body)
	}
	for p+4 <= end {
		extType := binary.BigEndian.Uint16(body[p : p+2])
		extLen := int(binary.BigEndian.Uint16(body[p+2 : p+4]))
		p += 4
		if p+extLen > end {
			break
		}
		if extType == 0x0000 {
			ext := body[p : p+extLen]
			if len(ext) < 2 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			ep := 2
			listEnd := 2 + listLen
			if listEnd > len(ext) {
				listEnd = len(ext)
			}
			for ep+3 <= listEnd {
				nameType := ext[ep]
				nameLen := int(binary.BigEndian.Uint16(ext[ep+1 : ep+3]))
				ep += 3
				if ep+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					return strings.ToLower(strings.TrimSuffix(string(ext[ep:ep+nameLen]), "."))
				}
				ep += nameLen
			}
			return ""
		}
		p += extLen
	}
	return ""
}

// IsValidDNSName reports whether name is a plausible DNS hostname (and not a
// literal IP address or empty string). A single trailing dot is ignored for
// validation.
func IsValidDNSName(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if len(name) == 0 || len(name) > 253 || net.ParseIP(name) != nil || !strings.Contains(name, ".") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '-' || c == '.' || c == '_':
		default:
			return false
		}
	}
	return true
}
