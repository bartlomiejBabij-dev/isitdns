package probe

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
)

const (
	maxAddrs     = 8
	stragglers   = time.Second            // extra time for slow addresses once one has answered
	listenFor    = 300 * time.Millisecond // how long to wait for a greeting
	otherTimeout = 1500 * time.Millisecond
)

// probeTCP connects to every address of the target at once.
func (p *Prober) probeTCP(ctx context.Context, f *Facts) {
	t := f.Target
	addrs := f.DNS.System.Addrs
	if t.Host == "localhost" {
		// Which of the two "localhost" means depends on the program, so check both.
		addrs = []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback()}
	}
	if len(addrs) > maxAddrs {
		addrs = addrs[:maxAddrs]
	}
	p.step("connecting to " + t.Addr())
	var plain chan []Dial
	if t.Guessed {
		// Nobody said https. Browsers fall back to http, and so do we.
		plain = make(chan []Dial, 1)
		go func() { plain <- p.dialAll(ctx, addrs, 80) }()
	}
	f.TCP = p.dialAll(ctx, addrs, t.Port)
	if t.Host == "localhost" {
		// A machine without IPv6 has only one localhost, and that is fine.
		f.TCP = slices.DeleteFunc(f.TCP, func(d Dial) bool { return d.Kind == neterr.NoRoute })
	}

	if f.Reached() == nil && t.Guessed {
		fallback := <-plain
		if slices.ContainsFunc(fallback, Dial.OK) {
			f.NoHTTPS = true
			f.Target.Scheme, f.Target.Port, f.Target.TLS = "http", 80, false
			f.TCP = fallback
		}
	}
	if d := f.Reached(); d != nil && !f.Target.TLS && !f.Target.HTTP {
		p.listen(ctx, d)
	}
}

// dialAll opens a connection to each address. Once one of them answers, the
// others get a second to follow before they count as dead.
func (p *Prober) dialAll(ctx context.Context, addrs []netip.Addr, port int) []Dial {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	type outcome struct {
		i int
		d Dial
	}
	out := make([]Dial, len(addrs))
	results := make(chan outcome, len(addrs))
	start := time.Now()
	for i, ip := range addrs {
		addr := netip.AddrPortFrom(ip, uint16(port))
		out[i] = Dial{Addr: addr, Kind: neterr.TimedOut}
		go func() { results <- outcome{i, p.dial(ctx, addr)} }()
	}
	var late <-chan time.Time
	for range addrs {
		select {
		case r := <-results:
			out[r.i] = r.d
			if r.d.OK() && late == nil {
				late = time.After(stragglers)
			}
		case <-late:
			for i := range out {
				if out[i].Kind == neterr.TimedOut && out[i].Took == 0 {
					out[i].Took = time.Since(start)
				}
			}
			return out
		}
	}
	return out
}

func (p *Prober) dial(ctx context.Context, addr netip.AddrPort) Dial {
	start := time.Now()
	conn, err := p.Dialer(ctx, "tcp", addr.String())
	d := Dial{Addr: addr, Kind: neterr.Of(err), Took: time.Since(start)}
	if err == nil {
		conn.Close()
	}
	return d
}

// listen waits briefly for a greeting. SSH, SMTP and MySQL introduce
// themselves; a Docker port with nothing behind it hangs up instead.
func (p *Prober) listen(ctx context.Context, d *Dial) {
	conn, err := p.Dialer(ctx, "tcp", d.Addr.String())
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(listenFor))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if n > 0 {
		d.Banner = firstLine(buf[:n])
		return
	}
	kind := neterr.Of(err)
	d.HungUp = kind == neterr.Closed || kind == neterr.Reset
}

// firstLine returns the readable part of a greeting, or nothing if it is binary.
func firstLine(b []byte) string {
	line, _, _ := strings.Cut(string(b), "\n")
	line = strings.TrimSpace(line)
	for _, c := range line {
		if c < ' ' || c > '~' {
			return ""
		}
	}
	if len(line) > 60 {
		line = line[:60] + "…"
	}
	return line
}

// askAround runs once no address accepted a connection. It gathers what is
// needed to tell a dead server from a firewall, a stale DNS answer or a missing
// VPN.
func (p *Prober) askAround(ctx context.Context, f *Facts, public *lookups) {
	if f.Target.IsLoopback() {
		return
	}
	f.Net = p.checkNet(ctx, true)

	p.step("looking for signs of life on other ports")
	quick, cancel := context.WithTimeout(ctx, min(p.Timeout, otherTimeout))
	defer cancel()
	ports := slices.DeleteFunc([]int{443, 80, 22}, func(port int) bool { return port == f.Target.Port })
	alive := make(chan Dial, len(ports))
	for _, port := range ports {
		go func() { alive <- p.dial(quick, netip.AddrPortFrom(f.TCP[0].Addr.Addr(), uint16(port))) }()
	}
	for range ports {
		if d := <-alive; d.OK() {
			f.OtherPort = append(f.OtherPort, d)
		}
	}
	slices.SortFunc(f.OtherPort, func(a, b Dial) int { return int(a.Addr.Port()) - int(b.Addr.Port()) })
	p.compare(ctx, f, public)
}

// compare tries the address that public DNS gives, if it is a different one.
// When that works, the local answer is to blame.
func (p *Prober) compare(ctx context.Context, f *Facts, public *lookups) {
	if f.DNS.Literal || f.Proxy != nil {
		return
	}
	public.wait(ctx)
	var other []netip.Addr
	for _, a := range f.DNS.Public {
		for _, ip := range a.Addrs {
			if !slices.Contains(f.DNS.System.Addrs, ip) && !slices.Contains(other, ip) {
				other = append(other, ip)
			}
		}
	}
	// Large sites hand out different addresses all the time. That only means
	// something if none of them is the same.
	if len(other) == 0 || overlaps(f.DNS.System.Addrs, f.DNS.Public) {
		return
	}
	p.step("trying the address other DNS servers give")
	for _, d := range p.dialAll(ctx, other[:min(len(other), 4)], f.Target.Port) {
		if !d.OK() {
			continue
		}
		if f.Target.TLS {
			if t := p.tlsVia(ctx, f, d.Addr); t.Problem != "" {
				continue
			}
		}
		f.Elsewhere = &d
		return
	}
}

func overlaps(addrs []netip.Addr, answers []dns.Answer) bool {
	return slices.ContainsFunc(answers, func(a dns.Answer) bool {
		return slices.ContainsFunc(a.Addrs, func(ip netip.Addr) bool { return slices.Contains(addrs, ip) })
	})
}

// dialHost connects to host:port the way an ordinary program would.
func (p *Prober) dialHost(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return p.Dialer(ctx, network, addr)
	}
	addrs, err := p.System(ctx, host)
	if err != nil {
		return nil, err
	}
	err = &net.DNSError{Err: "no address", Name: host, IsNotFound: true}
	for _, ip := range addrs {
		var conn net.Conn
		if conn, err = p.Dialer(ctx, network, net.JoinHostPort(ip.String(), port)); err == nil {
			return conn, nil
		}
	}
	return nil, err
}
