// Package probe collects facts about a connection, layer by layer: DNS, TCP,
// TLS, HTTP. It has no opinions. What the facts mean is decided in package
// verdict.
package probe

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
	"github.com/bartlomiejBabij-dev/isitdns/internal/target"
)

// Facts is everything one run found out. Pointers are nil for layers that were
// not reached.
type Facts struct {
	Target  target.Target
	Cluster *target.Target // the mongodb+srv:// address whose SRV record led to Target
	Self    bool           // no target was given: this is a check of the user's own connection
	DNS     DNS
	Proxy   *Proxy
	Ignored string // a proxy setting this program cannot use, such as SOCKS
	TCP     []Dial
	TLS     *TLS
	HTTP    *HTTP

	// Follow-up questions, asked only when something failed.
	Net       *Net   // is there any internet at all?
	OtherPort []Dial // is the machine alive on another port?
	Elsewhere *Dial  // does an address given by public DNS work better?
	NoHTTPS   bool   // port 443 is closed, so port 80 was checked instead
	Next      *Facts // the address this one redirects to, when that is what fails
}

// Dial is one attempt to open a TCP connection.
type Dial struct {
	Addr   netip.AddrPort
	Kind   neterr.Kind // empty when it worked
	Took   time.Duration
	Banner string // what the server said first, if it speaks first
	HungUp bool   // the server accepted the connection and closed it right away
}

// OK reports whether the connection was established.
func (d Dial) OK() bool { return d.Kind == neterr.None }

// Net describes the way to the internet, independent of DNS.
type Net struct {
	LocalIP netip.Addr // the address this machine would use
	Checked bool       // false when third parties must not be contacted
	Online  bool       // a well-known address accepted a connection
	Portal  bool       // web traffic ends up at a login page
}

// Prober runs the checks. New returns one for the real world; tests replace
// the fields to run it against a fake internet.
type Prober struct {
	Timeout   time.Duration // patience per step
	Direct    bool          // ignore proxy settings
	Private   bool          // never contact third parties
	UserAgent string
	Progress  func(step string)

	Now        func() time.Time
	System     func(ctx context.Context, host string) ([]netip.Addr, error)
	SystemSRV  func(ctx context.Context, service, host string) ([]dns.Service, error)
	Dialer     func(ctx context.Context, network, addr string) (net.Conn, error)
	ProxyFor   func(*http.Request) (*url.URL, error)
	Configured []dns.Server // resolvers of this machine
	Public     []dns.Server // resolvers for a second opinion
	Controls   []string     // addresses that answer whenever the internet works
	HostsFile  string       // path of the hosts file
	ReadFile   func(path string) ([]byte, error)
	Roots      *x509.CertPool
	LocalIP    func() netip.Addr
}

// SelfCheckURL answers 204 unless a login page gets in the way.
const SelfCheckURL = "http://cp.cloudflare.com/generate_204"

// New returns a Prober for this machine.
func New() *Prober {
	return &Prober{
		Timeout:    5 * time.Second,
		UserAgent:  "isitdns",
		Now:        time.Now,
		System:     systemLookup,
		SystemSRV:  systemSRV,
		Dialer:     (&net.Dialer{}).DialContext,
		ProxyFor:   http.ProxyFromEnvironment,
		Configured: configuredServers(),
		Public:     dns.Public,
		Controls:   []string{"1.1.1.1:443", "8.8.8.8:443", "[2606:4700:4700::1111]:443"},
		HostsFile:  hostsFilePath(),
		ReadFile:   os.ReadFile,
		LocalIP:    localIP,
	}
}

func (p *Prober) step(text string) {
	if p.Progress != nil {
		p.Progress(text)
	}
}

// Self checks this machine's own connection.
func (p *Prober) Self(ctx context.Context) *Facts {
	t, err := target.Parse(SelfCheckURL)
	if err != nil {
		panic(err) // a constant that does not parse is a programming error
	}
	f := p.run(ctx, t, true)
	if f.Net == nil {
		f.Net = p.checkNet(ctx, false)
	}
	return f
}

// Run checks one target, layer by layer, and stops at the first one that fails.
func (p *Prober) Run(ctx context.Context, t target.Target) *Facts {
	f := p.run(ctx, t, false)
	if f.HTTP != nil && f.HTTP.next != nil {
		f.Next = p.run(ctx, *f.HTTP.next, false)
	}
	return f
}

func (p *Prober) run(ctx context.Context, t target.Target, self bool) *Facts {
	f := &Facts{Target: t, Self: self}
	if t.SRV != "" && !p.followSRV(ctx, f) {
		return f
	}
	var (
		second *lookups
		proxy  *url.URL
	)
	if proxy, f.Ignored = p.proxyOf(t); proxy != nil {
		// The proxy does the lookup. This machine never learns the address.
		p.step("connecting through " + proxy.Host)
		f.Proxy = p.probeProxy(ctx, proxy, t)
		if !f.Proxy.OK() {
			return f
		}
	} else {
		p.step("asking DNS about " + f.Target.Display)
		second = p.probeDNS(ctx, f, p.addressOf(f.Target))
		if f.DNS.System.Status != dns.OK || f.Blocked() {
			return f
		}
		p.probeTCP(ctx, f)
		if f.Reached() == nil {
			p.askAround(ctx, f, second)
			return f
		}
	}

	if f.Target.TLS {
		p.step("checking the certificate")
		f.TLS = p.probeTLS(ctx, f)
		if f.TLS.Problem != "" {
			if f.TLS.byStranger() && f.Proxy == nil {
				f.Net = p.checkNet(ctx, true)
			}
			p.compare(ctx, f, second)
			return f
		}
	}
	if f.Target.HTTP {
		p.step("waiting for the web server")
		f.HTTP = p.probeHTTP(ctx, f)
	}
	return f
}

// Blocked reports whether the name was given an address that leads nowhere,
// the way ad blockers and parental filters do it.
func (f *Facts) Blocked() bool {
	d := f.DNS
	if d.Literal || f.Target.IsLoopback() || !leadsNowhere(d.System.Addrs) {
		return false
	}
	known := false
	for _, a := range d.Public {
		if leadsNowhere(a.Addrs) {
			return false // names like localtest.me are meant to lead back to this machine
		}
		known = known || a.Status == dns.OK
	}
	// Developers point names at 127.0.0.1 in the hosts file, and mean it.
	return d.System.Addrs[0].IsUnspecified() || known && len(d.Pinned) == 0
}

func leadsNowhere(addrs []netip.Addr) bool {
	return len(addrs) > 0 && !slices.ContainsFunc(addrs, func(ip netip.Addr) bool { return !ip.IsUnspecified() && !ip.IsLoopback() })
}

// Reached returns the first address that accepted a connection, or nil.
func (f *Facts) Reached() *Dial {
	for i := range f.TCP {
		if f.TCP[i].OK() {
			return &f.TCP[i]
		}
	}
	return nil
}

// checkNet finds out whether this machine is online, without using DNS. If DNS
// works, it can also look for a login page in the way.
func (p *Prober) checkNet(ctx context.Context, portal bool) *Net {
	p.step("checking whether you are online")
	n := &Net{LocalIP: p.LocalIP()}
	if p.Private || len(p.Controls) == 0 {
		return n
	}
	n.Checked = true
	ctx, cancel := context.WithTimeout(ctx, min(p.Timeout, 2*time.Second))
	defer cancel()
	page := make(chan bool, 1)
	go func() { page <- portal && p.behindPortal(ctx) }()
	results := make(chan bool, len(p.Controls))
	for _, addr := range p.Controls {
		go func() {
			conn, err := p.Dialer(ctx, "tcp", addr)
			if err == nil {
				conn.Close()
			}
			results <- err == nil
		}()
	}
	for range p.Controls {
		if <-results {
			n.Online = true
			break
		}
	}
	n.Portal = <-page
	return n
}

// behindPortal reports whether somebody else answers for a well-known server,
// the way hotel and airport networks do until the guest has signed in.
func (p *Prober) behindPortal(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, SelfCheckURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", p.UserAgent)
	transport := p.transport(nil)
	defer transport.CloseIdleConnections()
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode != http.StatusNoContent
}

// localIP asks the kernel which address it would use to reach the internet. No
// packet is sent.
func localIP() netip.Addr {
	for _, addr := range []string{"1.1.1.1:53", "[2606:4700:4700::1111]:53"} {
		conn, err := net.Dial("udp", addr)
		if err != nil {
			continue
		}
		defer conn.Close()
		if ap, err := netip.ParseAddrPort(conn.LocalAddr().String()); err == nil {
			return ap.Addr().Unmap()
		}
	}
	return netip.Addr{}
}
