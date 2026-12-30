package lab

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
)

// Record is what DNS says about a name.
type Record struct {
	Addrs   []string
	Alias   string        // a CNAME
	Servers []dns.Service // an SRV record
	RCode   int           // answer with this error instead
	Reason  uint16        // the extended error that goes with it, RFC 8914
	Bogus   bool          // the DNSSEC signatures are broken
	Large   bool          // the answer does not fit into a UDP packet
	Slow    time.Duration // the authoritative server takes its time
}

// Resolver is a DNS server. By default it knows what the public DNS knows.
type Resolver struct {
	net     *Internet
	mu      sync.Mutex
	special map[string]Record
	delay   time.Duration
	rcode   int // answer everything with this error
	asked   []string
}

// Say makes this resolver give its own answer for a name.
func (r *Resolver) Say(name string, rec Record) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.special == nil {
		r.special = map[string]Record{}
	}
	r.special[name] = rec
}

// Delay makes this resolver slow.
func (r *Resolver) Delay(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.delay = d
}

// Asked lists the names this resolver was asked about.
func (r *Resolver) Asked() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.asked...)
}

// Refuse makes this resolver turn everybody away.
func (r *Resolver) Refuse() { r.always(dns.RCodeRefused) }

// Fail makes this resolver unable to look anything up.
func (r *Resolver) Fail() { r.always(dns.RCodeServFail) }

func (r *Resolver) always(rcode int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rcode = rcode
}

func (r *Resolver) find(name string) (rec Record, zone string, known bool) {
	r.mu.Lock()
	rec, known = r.special[name]
	r.mu.Unlock()
	if known && (rec.RCode != 0 || len(rec.Addrs)+len(rec.Servers) > 0 || rec.Alias != "") {
		return rec, "", true
	}
	r.net.mu.Lock()
	defer r.net.mu.Unlock()
	if !known {
		rec, known = r.net.records[name]
	}
	for zone = name; zone != "." && !r.net.zones[zone]; {
		zone = parent(zone)
	}
	return rec, zone, known
}

// AddDNS puts another DNS server into the network settings of the machine
// under test, before the router. It works like the router.
func (i *Internet) AddDNS(ip string) *Resolver {
	r := &Resolver{net: i}
	i.listenDNS(ip, r)
	i.Prober.Configured = append([]dns.Server{{Addr: net.JoinHostPort(ip, "53")}}, i.Prober.Configured...)
	return r
}

func (i *Internet) listenDNS(ip string, r *Resolver) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		i.t.Fatal(err)
	}
	i.t.Cleanup(func() { udp.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			go func() {
				if answer, err := r.answer(q, true); err == nil {
					udp.WriteTo([]byte("a stray packet"), from) // the client has to cope with those
					udp.WriteTo(answer, from)
				}
			}()
		}
	}()
	addr := net.JoinHostPort(ip, "53")
	i.route("udp", addr, route{to: udp.LocalAddr().String()})
	i.Serve(addr, func(conn net.Conn) {
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, q); err != nil {
			return
		}
		if answer, err := r.answer(q, false); err == nil {
			conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
		}
	})
}

func (r *Resolver) overHTTPS() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q, err := io.ReadAll(req.Body)
		if err == nil {
			q, err = r.answer(q, false)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(q)
	})
}

// answer builds a DNS response by hand, so that a mistake in the client cannot
// hide behind the same mistake in the server.
func (r *Resolver) answer(q []byte, udp bool) ([]byte, error) {
	name, qtype, end, err := question(q)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	delay, always := r.delay, r.rcode
	r.asked = append(r.asked, name)
	r.mu.Unlock()
	time.Sleep(delay)

	const response, truncated, recursive, checkingOff = 0x8080, 0x0200, 0x0100, 0x0010
	flags := response | binary.BigEndian.Uint16(q[2:])&(recursive|checkingOff)
	var (
		answers, authority [][]byte
		reason             uint16
	)
	add := func(owner string, rtype uint16, data []byte) {
		answers = append(answers, record(owner, rtype, data))
	}
	for owner := name; ; {
		rec, zone, known := r.find(owner)
		time.Sleep(rec.Slow)
		if always != 0 {
			rec, known = Record{RCode: always}, true
		}
		if rec.Bogus && flags&checkingOff == 0 {
			rec = Record{RCode: dns.RCodeServFail, Reason: rec.Reason}
		}
		if rec.RCode != 0 {
			flags |= uint16(rec.RCode)
			reason = rec.Reason
			break
		}
		if rec.Large && udp {
			flags |= truncated
			break
		}
		if rec.Alias != "" {
			add(owner, dns.TypeCNAME, wire(rec.Alias))
			owner = rec.Alias
			continue
		}
		for _, s := range rec.Addrs {
			if ip := netip.MustParseAddr(s); ip.Is4() && qtype == dns.TypeA || ip.Is6() && qtype == dns.TypeAAAA {
				add(owner, qtype, ip.AsSlice())
			}
		}
		for _, s := range rec.Servers {
			if qtype == dns.TypeSRV {
				data := binary.BigEndian.AppendUint16(nil, uint16(s.Priority))
				data = binary.BigEndian.AppendUint16(data, 0) // weight
				data = binary.BigEndian.AppendUint16(data, uint16(s.Port))
				add(owner, qtype, append(data, wire(s.Host)...))
			}
		}
		if len(answers) == 0 || !known {
			if zone == "" {
				zone = parent(owner)
			}
			if zone == "." {
				zone = ""
			}
			soa := append(append(wire("ns1.lab"), wire("hostmaster.lab")...), make([]byte, 20)...)
			authority = append(authority, record(zone, dns.TypeSOA, soa))
		}
		if !known {
			flags |= dns.RCodeNXDomain
		}
		break
	}

	out := binary.BigEndian.AppendUint16(append([]byte(nil), q[:2]...), flags)
	for _, n := range []int{1, len(answers), len(authority), 1} {
		out = binary.BigEndian.AppendUint16(out, uint16(n))
	}
	out = append(out, q[12:end]...)
	for _, rr := range append(answers, authority...) {
		out = append(out, rr...)
	}
	var options []byte
	if reason != 0 {
		options = binary.BigEndian.AppendUint16([]byte{0, 15, 0, 2}, reason)
	}
	return append(out, record("", dns.TypeOPT, options)...), nil
}

func question(q []byte) (name string, qtype uint16, end int, err error) {
	var labels []string
	for end = 12; ; {
		if end >= len(q) {
			return "", 0, 0, errShort
		}
		n := int(q[end])
		end++
		if n == 0 {
			break
		}
		if end+n > len(q) {
			return "", 0, 0, errShort
		}
		labels = append(labels, string(q[end:end+n]))
		end += n
	}
	if end+4 > len(q) {
		return "", 0, 0, errShort
	}
	return strings.ToLower(strings.Join(labels, ".")), binary.BigEndian.Uint16(q[end:]), end + 4, nil
}

func record(owner string, rtype uint16, data []byte) []byte {
	b := binary.BigEndian.AppendUint16(wire(owner), rtype)
	b = append(b, 0, 1, 0, 0, 0, 60) // class IN, TTL 60; the OPT record gets a harmless mix of both
	if rtype == dns.TypeOPT {
		copy(b[len(b)-6:], []byte{4, 208, 0, 0, 0, 0})
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func wire(name string) []byte {
	var b []byte
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			b = append(append(b, byte(len(label))), label...)
		}
	}
	return append(b, 0)
}
