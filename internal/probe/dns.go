package probe

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
	"github.com/bartlomiejBabij-dev/isitdns/internal/target"
)

// DNS is what different sources say about the name.
type DNS struct {
	Literal     bool         // the target is an address, there was nothing to look up
	System      dns.Answer   // what programs on this machine get
	Configured  []dns.Answer // this machine's resolvers, asked one by one
	Public      []dns.Answer // well-known resolvers, for comparison
	Pinned      []netip.Addr // the hosts file overrides DNS with these
	HostsFile   string
	Unvalidated *dns.Answer // the answer without DNSSEC checks, when they failed
}

const (
	graceOK     = 300 * time.Millisecond // how long a good answer waits for second opinions
	slowLookup  = 800 * time.Millisecond // slower than this is worth an explanation
	graceSilent = 500 * time.Millisecond // how long to hope once every resolver stayed silent
	systemLimit = 11 * time.Second       // two rounds of the usual 5 s resolver timeout
)

// lookups are questions still in flight. Answers can be collected late, when a
// later layer turns out to need them. Only one goroutine may use the methods.
type lookups struct {
	answers []dns.Answer
	results chan result
	left    int
}

type result struct {
	i      int
	answer dns.Answer
}

// question is one thing to ask every source about.
type question struct {
	name   string
	system func(ctx context.Context) (dns.Answer, error)
	raw    func(ctx context.Context, c *dns.Client, s dns.Server) dns.Answer
}

func (p *Prober) addressOf(t target.Target) question {
	return question{
		name: t.Host,
		system: func(ctx context.Context) (dns.Answer, error) {
			addrs, err := p.System(ctx, t.Host)
			return dns.Answer{Addrs: addrs}, err
		},
		raw: func(ctx context.Context, c *dns.Client, s dns.Server) dns.Answer { return c.Lookup(ctx, s, t.Host) },
	}
}

func (p *Prober) serversOf(t target.Target) question {
	name := "_" + t.SRV + "._tcp." + t.Host
	return question{
		name: name,
		system: func(ctx context.Context) (dns.Answer, error) {
			services, err := p.SystemSRV(ctx, t.SRV, t.Host)
			return dns.Answer{Services: services}, err
		},
		raw: func(ctx context.Context, c *dns.Client, s dns.Server) dns.Answer { return c.LookupSRV(ctx, s, name) },
	}
}

func (p *Prober) client() *dns.Client {
	return &dns.Client{
		Timeout: min(p.Timeout, 1500*time.Millisecond),
		Dial:    p.Dialer,
		HTTP:    &http.Client{Transport: p.transport(nil)},
	}
}

func (p *Prober) ask(ctx context.Context, servers []dns.Server, q question) *lookups {
	l := &lookups{
		answers: make([]dns.Answer, len(servers)),
		results: make(chan result, len(servers)),
		left:    len(servers),
	}
	client := p.client()
	for i, server := range servers {
		l.answers[i].Server = server
		go func() { l.results <- result{i, q.raw(ctx, client, server)} }()
	}
	return l
}

func (l *lookups) put(r result) {
	l.answers[r.i] = r.answer
	l.left--
}

// wait collects answers until all are in or ctx is done.
func (l *lookups) wait(ctx context.Context) {
	for l.left > 0 {
		select {
		case r := <-l.results:
			l.put(r)
		case <-ctx.Done():
			return
		}
	}
}

func (l *lookups) waitFor(ctx context.Context, d time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	l.wait(ctx)
}

// silent reports whether every resolver was asked and none said anything useful.
func (l *lookups) silent() bool {
	return l.left == 0 && len(l.answers) > 0 &&
		!slices.ContainsFunc(l.answers, func(a dns.Answer) bool { return !a.Status.Silent() })
}

// followSRV replaces a cluster address by the first server its SRV record names.
func (p *Prober) followSRV(ctx context.Context, f *Facts) bool {
	p.step("asking DNS for the servers of " + f.Target.Display)
	p.probeDNS(ctx, f, p.serversOf(f.Target))
	if f.DNS.System.Status != dns.OK {
		return false
	}
	first, cluster := f.DNS.System.Services[0], f.Target
	f.Cluster = &cluster
	f.Target.SRV = ""
	f.Target.Host, f.Target.Port = strings.TrimSuffix(first.Host, "."), first.Port
	f.Target.Display = f.Target.Host
	return true
}

// probeDNS fills f.DNS and returns the public lookups that may still be running.
func (p *Prober) probeDNS(ctx context.Context, f *Facts, q question) *lookups {
	f.DNS = DNS{}
	t, d := f.Target, &f.DNS
	if ip, ok := t.IP(); ok {
		d.Literal = true
		d.System = dns.Answer{Status: dns.OK, Addrs: []netip.Addr{ip}}
		return &lookups{}
	}
	d.HostsFile = p.HostsFile
	d.Pinned = p.pinned(t.Host)

	sysCtx, cancel := context.WithTimeout(ctx, systemLimit)
	defer cancel()
	system := make(chan dns.Answer, 1)
	go func() {
		start := time.Now()
		a, err := q.system(sysCtx)
		a.Status, a.Took = systemStatus(a, err), time.Since(start)
		system <- a
	}()

	configured, public := &lookups{}, &lookups{}
	if !t.IsLoopback() && !t.IsShortName() {
		configured = p.ask(ctx, p.Configured, q)
	}
	if !p.Private && !t.IsPrivateName() {
		public = p.ask(ctx, p.Public, q)
	}
	d.Configured, d.Public = configured.answers, public.answers

	// Programs wait for the system resolver, so the verdict does too, unless
	// every resolver behind it has already proved silent.
	var giveUp <-chan time.Time
	for d.System.Status == dns.Pending {
		select {
		case d.System = <-system:
		case r := <-configured.results:
			configured.put(r)
			if configured.silent() {
				giveUp = time.After(graceSilent)
			}
		case r := <-public.results:
			public.put(r)
		case <-giveUp:
			d.System = dns.Answer{Status: d.Configured[0].Status}
		case <-sysCtx.Done():
			d.System = dns.Answer{Status: dns.Timeout, Took: systemLimit}
		}
	}

	if d.System.Status == dns.OK {
		if d.System.Took > slowLookup {
			configured.wait(ctx) // find out which resolver holds everything up
		}
		configured.waitFor(ctx, graceOK)
		public.waitFor(ctx, graceOK)
		if leadsNowhere(d.System.Addrs) {
			public.wait(ctx) // is that on purpose, or a filter?
		}
		return public
	}
	configured.wait(ctx)
	if f.Net = p.checkNet(ctx, false); f.Net.Checked && !f.Net.Online {
		public.waitFor(ctx, graceOK) // nobody out there is going to answer
	} else {
		public.wait(ctx)
	}
	d.System.Status = d.realStatus()
	p.retryUnvalidated(ctx, d, q.name)
	return public
}

// realStatus says why the system's lookup failed. Systems like to report every
// failure as "not found" or "server misbehaving", but the resolvers themselves
// are more honest.
func (d *DNS) realStatus() dns.Status {
	status := d.System.Status
	if status != dns.NXDomain && status != dns.Failed && status != dns.ServFail {
		return status
	}
	for _, a := range d.Configured {
		if a.Status != dns.Pending && !a.Status.Silent() && a.Status != dns.ServFail {
			return status // a definite answer, so there is nothing to explain
		}
	}
	for _, answers := range [][]dns.Answer{d.Configured, d.Public} {
		for _, a := range answers {
			if a.Status == dns.ServFail {
				return dns.ServFail
			}
		}
	}
	if len(d.Configured) > 0 {
		first := d.Configured[0].Status
		if first == dns.Refused || first.Silent() && status != dns.ServFail {
			return first
		}
	}
	return status
}

// retryUnvalidated asks a resolver that failed again, this time without DNSSEC
// checks. If that works, the domain's signatures are what is broken.
func (p *Prober) retryUnvalidated(ctx context.Context, d *DNS, host string) {
	for _, a := range slices.Concat(d.Public, d.Configured) {
		if a.Status == dns.ServFail {
			answer := p.client().LookupUnvalidated(ctx, a.Server, host)
			d.Unvalidated = &answer
			return
		}
	}
}

func systemStatus(a dns.Answer, err error) dns.Status {
	var dnsErr *net.DNSError
	switch {
	case err == nil && len(a.Addrs)+len(a.Services) > 0:
		return dns.OK
	case err == nil:
		return dns.NoAddress
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return dns.NXDomain
	case errors.As(err, &dnsErr) && dnsErr.IsTimeout, neterr.Of(err) == neterr.TimedOut:
		return dns.Timeout
	case neterr.Of(err) == neterr.NoRoute:
		return dns.Unreachable
	case errors.As(err, &dnsErr) && strings.Contains(dnsErr.Err, "misbehaving"):
		return dns.ServFail
	case neterr.Of(err) == neterr.Refused:
		return dns.Down
	}
	return dns.Failed
}

// systemLookup resolves a name the way other programs on this machine do.
func systemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound && runtime.GOOS == "linux" {
		// A static binary does not see what nsswitch.conf adds to DNS: mDNS,
		// LDAP, local containers. getent does.
		if found := getent(ctx, host); len(found) > 0 {
			addrs, err = found, nil
		}
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs, err
}

// systemSRV returns the servers of an SRV record, the preferred one first.
func systemSRV(ctx context.Context, service, host string) ([]dns.Service, error) {
	_, records, err := net.DefaultResolver.LookupSRV(ctx, service, "tcp", host)
	var out []dns.Service
	for _, r := range records {
		out = append(out, dns.Service{Host: r.Target, Port: int(r.Port), Priority: int(r.Priority)})
	}
	return out, err
}

func getent(ctx context.Context, host string) []netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "getent", "ahosts", "--", host).Output()
	if err != nil {
		return nil
	}
	var addrs []netip.Addr
	for _, line := range strings.Split(string(out), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			if ip, err := netip.ParseAddr(fields[0]); err == nil && !slices.Contains(addrs, ip) {
				addrs = append(addrs, ip)
			}
		}
	}
	return addrs
}

func configuredServers() []dns.Server {
	if runtime.GOOS == "windows" {
		return nil // no resolv.conf; the system lookup has to do
	}
	text, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	return dns.ParseResolvConf(string(text))
}

func hostsFilePath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("SystemRoot"), `System32\drivers\etc\hosts`)
	}
	return "/etc/hosts"
}

// pinned returns the addresses the hosts file assigns to host.
func (p *Prober) pinned(host string) []netip.Addr {
	text, err := p.ReadFile(p.HostsFile)
	if err != nil {
		return nil
	}
	var addrs []netip.Addr
	for _, line := range strings.Split(string(text), "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		for _, name := range fields[1:] {
			if strings.EqualFold(strings.TrimSuffix(name, "."), host) {
				addrs = append(addrs, ip.Unmap())
			}
		}
	}
	return addrs
}
