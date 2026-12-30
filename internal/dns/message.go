// Package dns is a deliberately small DNS client. The standard library can
// resolve names, but it hides the details a diagnosis needs: the response
// code, who denied the name, the alias chain and why a resolver refused.
package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Record types used by this package.
const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeOPT   uint16 = 41
)

// Response codes from RFC 1035.
const (
	RCodeOK       = 0
	RCodeServFail = 2
	RCodeNXDomain = 3
	RCodeRefused  = 5
)

const (
	flagResponse         = 1 << 15
	flagTruncated        = 1 << 9
	flagRecursion        = 1 << 8
	flagCheckingDisabled = 1 << 4

	classIN      = 1
	optionEDE    = 15   // RFC 8914, extended DNS errors
	maxUDPAnswer = 1232 // what fits everywhere without fragmentation
)

var errMalformed = errors.New("malformed DNS message")

// Message is the part of a DNS response that matters for a diagnosis.
type Message struct {
	ID        uint16
	Question  string
	QType     uint16
	Truncated bool
	RCode     int
	Addrs     []netip.Addr
	Services  []Service
	Aliases   []string // where the name points to, following CNAME records in order
	Zone      string   // the zone whose SOA record came with a negative answer
	Reason    string   // why the resolver failed, in its own words (RFC 8914)
}

// Service is a server named by an SRV record.
type Service struct {
	Host     string
	Port     int
	Priority int // lower comes first
}

// Pack builds a recursive query. With noValidate the resolver is asked to skip
// DNSSEC checks, which tells broken signatures from broken servers.
func Pack(id uint16, name string, qtype uint16, noValidate bool) ([]byte, error) {
	flags := uint16(flagRecursion)
	if noValidate {
		flags |= flagCheckingDisabled
	}
	b := make([]byte, 0, 40+len(name))
	b = binary.BigEndian.AppendUint16(b, id)
	b = binary.BigEndian.AppendUint16(b, flags)
	for _, count := range []uint16{1, 0, 0, 1} { // questions, answers, authority, additional
		b = binary.BigEndian.AppendUint16(b, count)
	}
	b, err := AppendName(b, name)
	if err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, classIN)
	// EDNS0: a root name, the OPT type, our buffer size, no flags, no options.
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, TypeOPT)
	b = binary.BigEndian.AppendUint16(b, maxUDPAnswer)
	return append(b, 0, 0, 0, 0, 0, 0), nil
}

// AppendName encodes a hostname as length-prefixed labels.
func AppendName(b []byte, name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 {
		return nil, errors.New("the name is too long for DNS")
	}
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			if label == "" || len(label) > 63 {
				return nil, fmt.Errorf("%q is not a valid DNS name", name)
			}
			b = append(append(b, byte(len(label))), label...)
		}
	}
	return append(b, 0), nil
}

// Unpack decodes a response. It accepts anything and never panics; the fuzz
// test keeps it that way.
func Unpack(b []byte) (Message, error) {
	var m Message
	if len(b) < 12 {
		return m, errMalformed
	}
	flags := binary.BigEndian.Uint16(b[2:])
	if flags&flagResponse == 0 {
		return m, errMalformed
	}
	m.ID = binary.BigEndian.Uint16(b)
	m.Truncated = flags&flagTruncated != 0
	m.RCode = int(flags & 0xF)
	questions := int(binary.BigEndian.Uint16(b[4:]))
	answers := int(binary.BigEndian.Uint16(b[6:]))
	authority := int(binary.BigEndian.Uint16(b[8:]))
	additional := int(binary.BigEndian.Uint16(b[10:]))

	off := 12
	for i := 0; i < questions; i++ {
		name, next, err := readName(b, off)
		if err != nil || next+4 > len(b) {
			return m, errMalformed
		}
		m.Question, m.QType = name, binary.BigEndian.Uint16(b[next:])
		off = next + 4
	}

	aliases := map[string]string{}
	for i := 0; i < answers+authority+additional; i++ {
		owner, next, err := readName(b, off)
		if err != nil || next+10 > len(b) {
			if m.Truncated {
				break // the rest was cut off on purpose
			}
			return m, errMalformed
		}
		rtype := binary.BigEndian.Uint16(b[next:])
		ttl := binary.BigEndian.Uint32(b[next+4:])
		start := next + 10
		end := start + int(binary.BigEndian.Uint16(b[next+8:]))
		if end > len(b) {
			if m.Truncated {
				break
			}
			return m, errMalformed
		}
		data := b[start:end]
		switch inAnswer := i < answers; {
		case inAnswer && rtype == TypeA && len(data) == 4, inAnswer && rtype == TypeAAAA && len(data) == 16:
			ip, _ := netip.AddrFromSlice(data)
			m.Addrs = append(m.Addrs, ip)
		case inAnswer && rtype == TypeSRV && len(data) > 6:
			if host, _, err := readName(b, start+6); err == nil {
				m.Services = append(m.Services, Service{
					Host:     strings.ToLower(host),
					Port:     int(binary.BigEndian.Uint16(data[4:])),
					Priority: int(binary.BigEndian.Uint16(data)),
				})
			}
		case inAnswer && rtype == TypeCNAME:
			if to, _, err := readName(b, start); err == nil {
				aliases[strings.ToLower(owner)] = to
			}
		case !inAnswer && rtype == TypeSOA && m.Zone == "":
			if m.Zone = strings.ToLower(owner); owner == "" {
				m.Zone = "."
			}
		case !inAnswer && rtype == TypeOPT:
			m.RCode |= int(ttl>>24) << 4
			m.Reason = extendedError(data)
		}
		off = end
	}
	for name := strings.ToLower(m.Question); aliases[name] != ""; {
		to := aliases[name]
		delete(aliases, name) // guards against loops
		m.Aliases = append(m.Aliases, to)
		name = strings.ToLower(to)
	}
	return m, nil
}

// readName decodes a possibly compressed name and returns the offset after it.
func readName(b []byte, off int) (name string, next int, err error) {
	var labels []string
	total, jumps := 0, 0
	for {
		if off >= len(b) {
			return "", 0, errMalformed
		}
		n := int(b[off])
		switch n & 0xC0 {
		case 0x00:
			off++
			if n == 0 {
				if jumps == 0 {
					next = off
				}
				return strings.Join(labels, "."), next, nil
			}
			if off+n > len(b) {
				return "", 0, errMalformed
			}
			if total += n + 1; total > 255 {
				return "", 0, errMalformed
			}
			labels = append(labels, printable(b[off:off+n]))
			off += n
		case 0xC0:
			if off+1 >= len(b) {
				return "", 0, errMalformed
			}
			if jumps == 0 {
				next = off + 2
			}
			if jumps++; jumps > 16 {
				return "", 0, errMalformed
			}
			off = (n&0x3F)<<8 | int(b[off+1])
		default:
			return "", 0, errMalformed
		}
	}
}

// printable keeps control characters sent by a hostile server away from the
// user's terminal.
func printable(label []byte) string {
	clean := make([]byte, len(label))
	for i, c := range label {
		if c <= ' ' || c >= 0x7F || c == '.' {
			c = '?'
		}
		clean[i] = c
	}
	return string(clean)
}

var extendedErrors = map[uint16]string{
	3:  "stale answer",
	4:  "forged answer",
	5:  "DNSSEC state unknown",
	6:  "bad DNSSEC signature",
	7:  "DNSSEC signature expired",
	8:  "DNSSEC not valid yet",
	9:  "DNSSEC key missing",
	10: "DNSSEC signatures missing",
	12: "DNSSEC proof missing",
	15: "blocked",
	16: "censored",
	17: "filtered",
	18: "prohibited",
	22: "name servers do not answer",
	23: "name servers unreachable",
}

func extendedError(options []byte) string {
	for len(options) >= 4 {
		code := binary.BigEndian.Uint16(options)
		size := int(binary.BigEndian.Uint16(options[2:]))
		if 4+size > len(options) {
			return ""
		}
		if code == optionEDE && size >= 2 {
			return extendedErrors[binary.BigEndian.Uint16(options[4:])]
		}
		options = options[4+size:]
	}
	return ""
}
