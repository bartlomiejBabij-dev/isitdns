// Package lab is a fake internet on 127.0.0.1 for the tests: DNS servers, web
// servers, a proxy, a certificate authority and every way they can break.
//
// The program under test cannot tell the difference. It dials 203.0.113.7:443
// and gets a real TCP connection, only to a listener on this machine.
package lab

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
	"github.com/bartlomiejBabij-dev/isitdns/internal/probe"
)

// Now is the time in the lab, so that "expires in 9 days" stays true.
var Now = time.Date(2026, time.June, 15, 12, 0, 0, 0, time.UTC)

// Internet is one fake internet.
type Internet struct {
	Prober *probe.Prober // sees nothing but this internet
	Router *Resolver     // the DNS server of the machine under test, at 192.168.1.1
	Public *Resolver     // the machinery behind 1.1.1.1, 8.8.8.8 and 9.9.9.9
	CA     *Authority    // signs certificates that the machine trusts

	t       testing.TB
	mu      sync.Mutex
	routes  map[string]route // "tcp 203.0.113.7:443" → what happens there
	alive   map[string]bool  // machines that refuse connections to other ports
	records map[string]Record
	zones   map[string]bool
	hosts   string // the hosts file of the machine under test
	hidden  []dns.Server
	dialed  []string
	offline bool
}

type route struct {
	to    string        // the listener, or empty for silence
	errno syscall.Errno // how the connection fails right away
	delay time.Duration
}

// New returns an internet in which everything works. It knows example.com and
// the usual public services. Break it with the methods.
func New(t testing.TB) *Internet {
	i := &Internet{
		t:       t,
		routes:  map[string]route{},
		alive:   map[string]bool{},
		records: map[string]Record{},
		zones:   map[string]bool{".": true},
	}
	for _, zone := range []string{"com", "net", "org", "io", "dev", "pl", "uk", "co.uk", "example.com", "mongodb.net"} {
		i.zones[zone] = true
	}
	i.CA = i.publicCA()
	i.Router, i.Public = &Resolver{net: i}, &Resolver{net: i}
	i.listenDNS("192.168.1.1", i.Router)
	i.Prober = &probe.Prober{
		Timeout:    time.Second,
		UserAgent:  "isitdns/test",
		Now:        func() time.Time { return Now },
		System:     i.system,
		SystemSRV:  i.systemSRV,
		Dialer:     i.dial,
		Configured: []dns.Server{{Addr: "192.168.1.1:53"}},
		HostsFile:  "/etc/hosts",
		ReadFile:   i.readFile,
		Roots:      i.CA.pool,
		LocalIP:    func() netip.Addr { return netip.MustParseAddr("192.168.1.23") },
	}
	for _, public := range []struct{ name, ip string }{{"Cloudflare", "1.1.1.1"}, {"Google", "8.8.8.8"}, {"Quad9", "9.9.9.9"}} {
		i.listenDNS(public.ip, i.Public)
		i.Web(public.ip+":443", i.CA.Cert(public.ip), i.Public.overHTTPS())
		i.Prober.Public = append(i.Prober.Public, dns.Server{Name: public.name, Addr: public.ip + ":53", DoH: "https://" + public.ip + "/dns-query"})
	}
	i.Prober.Controls = []string{"1.1.1.1:443", "8.8.8.8:443"}
	i.Name("cp.cloudflare.com", "104.16.132.229")
	i.Web("104.16.132.229:80", nil, Status(204))
	i.Site("example.com", "203.0.113.7", Status(200))
	return i
}

// Name puts a name into the public DNS.
func (i *Internet) Name(name string, addrs ...string) { i.Record(name, Record{Addrs: addrs}) }

// Record puts a name into the public DNS.
func (i *Internet) Record(name string, r Record) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.records[name] = r
}

// Register makes a domain exist, even if nothing in it does.
func (i *Internet) Register(domain string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.zones[domain] = true
}

// Pin writes a line to the hosts file of the machine under test.
func (i *Internet) Pin(name, addr string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.hosts += "# a comment\n" + addr + "\t" + name + " # another comment\n"
}

func (i *Internet) readFile(path string) ([]byte, error) {
	if path != i.Prober.HostsFile {
		return nil, os.ErrNotExist
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	return []byte(i.hosts), nil
}

// Serve runs a TCP server at addr, such as "203.0.113.7:22".
func (i *Internet) Serve(addr string, handle func(net.Conn)) {
	l := i.listen()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handle(conn)
			}()
		}
	}()
	i.route("tcp", addr, route{to: l.Addr().String()})
}

func (i *Internet) listen() net.Listener {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		i.t.Fatal(err)
	}
	i.t.Cleanup(func() { l.Close() })
	return l
}

func (i *Internet) route(network, addr string, r route) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.routes[network+" "+addr] = r
	if host, _, err := net.SplitHostPort(addr); err == nil && r.to != "" {
		i.alive[host] = true
	}
}

// Silence makes a firewall drop everything sent to addr ("203.0.113.7:22").
func (i *Internet) Silence(addr string) {
	i.route("tcp", addr, route{})
	i.route("udp", addr, route{})
}

// Fail makes connections to addr fail at once.
func (i *Internet) Fail(addr string, errno syscall.Errno) {
	i.route("tcp", addr, route{errno: errno})
	i.route("udp", addr, route{errno: errno})
}

// Up makes a machine exist: it refuses connections to ports nobody serves.
// Machines that do not exist stay silent.
func (i *Internet) Up(ip string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.alive[ip] = true
}

// Delay makes every connection to addr take a while.
func (i *Internet) Delay(addr string, d time.Duration) {
	i.mu.Lock()
	defer i.mu.Unlock()
	r := i.routes["tcp "+addr]
	r.delay = d
	i.routes["tcp "+addr] = r
}

// Unplug cuts the line behind the router. The router itself keeps running, but
// it cannot look anything up any more.
func (i *Internet) Unplug() {
	i.Router.Fail()
	i.mu.Lock()
	defer i.mu.Unlock()
	clear(i.alive)
	for key := range i.routes {
		if !strings.Contains(key, " 192.168.") {
			delete(i.routes, key)
		}
	}
}

// HideDNS makes the machine under test keep quiet about its DNS servers, as
// Windows does. It still uses them.
func (i *Internet) HideDNS() {
	i.hidden, i.Prober.Configured = i.Prober.Configured, nil
}

// Offline switches Wi-Fi off.
func (i *Internet) Offline() {
	i.Prober.LocalIP = func() netip.Addr { return netip.Addr{} }
	i.mu.Lock()
	defer i.mu.Unlock()
	i.offline = true
}

// Dialed lists every address the program connected to, or sent packets to.
func (i *Internet) Dialed() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]string(nil), i.dialed...)
}

// dial is the only way out for the program under test.
func (i *Internet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	network = network[:3]
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	i.mu.Lock()
	i.dialed = append(i.dialed, addr)
	r, known := i.routes[network+" "+addr]
	if !known && i.alive[host] {
		r.errno = syscall.ECONNREFUSED
	}
	if i.offline {
		r = route{errno: syscall.ENETUNREACH}
	}
	i.mu.Unlock()

	fail := func(err error) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: network, Addr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr)), Err: err}
	}
	if r.delay > 0 {
		select {
		case <-time.After(r.delay):
		case <-ctx.Done():
			return fail(ctx.Err())
		}
	}
	switch {
	case r.errno != 0:
		if r.errno == syscall.ECONNREFUSED { // the others fail before anything leaves this machine
			time.Sleep(distance(addr))
		}
		return fail(os.NewSyscallError("connect", r.errno))
	case r.to == "":
		<-ctx.Done()
		return fail(ctx.Err())
	}
	lag := distance(addr)
	time.Sleep(lag)
	conn, err := (&net.Dialer{}).DialContext(ctx, network, r.to)
	if err != nil {
		return nil, err
	}
	return &farAway{Conn: conn, lag: lag}, nil
}

// distance makes up a plausible round-trip time.
func distance(addr string) time.Duration {
	ip := netip.MustParseAddrPort(addr).Addr()
	switch {
	case ip.IsLoopback():
		return 0
	case ip.IsPrivate():
		return 2 * time.Millisecond
	}
	bytes := ip.AsSlice()
	return time.Duration(9+3*(bytes[len(bytes)-1]%8)) * time.Millisecond
}

// farAway is a connection on which every answer takes a round trip.
type farAway struct {
	net.Conn
	lag     time.Duration
	waiting atomic.Bool
}

func (c *farAway) Write(b []byte) (int, error) {
	c.waiting.Store(true)
	return c.Conn.Write(b)
}

func (c *farAway) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.waiting.Swap(false) {
		time.Sleep(c.lag)
	}
	return n, err
}

// system resolves names the way an operating system does: hosts file first,
// then one DNS server after the other.
func (i *Internet) system(ctx context.Context, host string) ([]netip.Addr, error) {
	text, err := i.readFile(i.Prober.HostsFile)
	if err != nil {
		return nil, err
	}
	var pinned []netip.Addr
	for _, line := range strings.Split(string(text), "\n") {
		if fields := strings.Fields(line); len(fields) > 1 && fields[1] == host {
			pinned = append(pinned, netip.MustParseAddr(fields[0]))
		}
	}
	if len(pinned) > 0 {
		return pinned, nil
	}
	if host == "localhost" {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}, nil
	}
	a, err := i.stub(ctx, host, func(c *dns.Client, s dns.Server) dns.Answer { return c.Lookup(ctx, s, host) })
	return a.Addrs, err
}

func (i *Internet) systemSRV(ctx context.Context, service, host string) ([]dns.Service, error) {
	name := "_" + service + "._tcp." + host
	a, err := i.stub(ctx, name, func(c *dns.Client, s dns.Server) dns.Answer { return c.LookupSRV(ctx, s, name) })
	return a.Services, err
}

func (i *Internet) stub(ctx context.Context, name string, lookup func(*dns.Client, dns.Server) dns.Answer) (dns.Answer, error) {
	client := &dns.Client{Dial: i.dial, Timeout: i.Prober.Timeout}
	var last error = &net.DNSError{Err: "no DNS servers", Name: name, IsNotFound: true}
	for _, server := range append(i.hidden, i.Prober.Configured...) {
		a := lookup(client, server)
		switch a.Status {
		case dns.OK:
			return a, nil
		case dns.NXDomain, dns.NoAddress:
			return a, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		case dns.ServFail, dns.Refused:
			last = &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
		case dns.Down:
			last = os.NewSyscallError("read", syscall.ECONNREFUSED)
		case dns.Unreachable:
			last = os.NewSyscallError("connect", syscall.ENETUNREACH)
		default:
			last = &net.DNSError{Err: "i/o timeout", Name: name, IsTimeout: true}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return dns.Answer{}, last
}

// parent returns the zone above name, and "." at the top.
func parent(name string) string {
	_, rest, ok := strings.Cut(name, ".")
	if !ok || rest == "" {
		return "."
	}
	return rest
}

var errShort = errors.New("short DNS message")
