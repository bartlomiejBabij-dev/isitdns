package tests

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
	"github.com/bartlomiejBabij-dev/isitdns/internal/probe"
	"github.com/bartlomiejBabij-dev/isitdns/internal/target"
	"github.com/bartlomiejBabij-dev/isitdns/internal/verdict"
	"github.com/bartlomiejBabij-dev/isitdns/tests/lab"
)

// TestAdvice covers variations of the scenarios in which other advice helps.
func TestAdvice(t *testing.T) {
	t.Parallel()
	nothing := func(*lab.Internet) {}
	silence := func(addrs ...string) func(*lab.Internet) {
		return func(i *lab.Internet) {
			for _, addr := range addrs {
				i.Silence(addr)
			}
		}
	}
	certificate := func(change func(*x509.Certificate), names ...string) func(*lab.Internet) {
		return func(i *lab.Internet) { i.Web("203.0.113.7:443", i.CA.CertWith(change, names...), lab.Status(200)) }
	}
	for _, c := range []struct {
		about, args string
		exit        int
		world       func(*lab.Internet)
		want        string
	}{
		// Names.
		{"a missing letter", "githb.com", 53, nothing, "did you mean github.com?"},
		{"an extra letter", "api.githubb.com", 53, nothing, "did you mean api.github.com?"},
		{"a wrong letter", "gothub.com", 53, nothing, "did you mean github.com?"},
		{"a DNS server of few words", "--private gihtub.com", 53, func(i *lab.Internet) {
			i.Router.Say("gihtub.com", lab.Record{RCode: dns.RCodeNXDomain})
		}, "did you mean github.com?"},
		{"no idea", "a-very-unlikely-name.com", 53, nothing, "check the spelling"},
		{"two-part endings", "www.nosuchshop.co.uk", 53, nothing, "Nobody has registered nosuchshop.co.uk"},
		{"a short name on the web", "http://web/", 53, nothing, "from your own machine: use localhost and publish the port"},
		{"an alias without an address", "docs.example.com", 53, func(i *lab.Internet) {
			i.Record("docs.example.com", lab.Record{Alias: "empty.example.net"})
			i.Record("empty.example.net", lab.Record{})
		}, "is an alias (CNAME) of empty.example.net, which has no address"},

		// DNS servers.
		{"Docker's DNS server", "example.com", 53, func(i *lab.Internet) {
			i.Prober.Configured = []dns.Server{{Addr: "127.0.0.11:53"}}
			i.Up("127.0.0.11")
		}, "restart the container; 127.0.0.11 is Docker's built-in DNS server"},
		{"dnsmasq", "example.com", 53, func(i *lab.Internet) {
			i.Prober.Configured = []dns.Server{{Addr: "127.0.0.1:53"}}
			i.Up("127.0.0.1")
		}, "restart the DNS service on this machine"},
		{"two of them, both dead", "example.com", 53, func(i *lab.Internet) {
			i.AddDNS("192.168.1.2")
			i.Silence("192.168.1.2:53")
			i.Silence("192.168.1.1:53")
		}, "Your first DNS server 192.168.1.2 does not answer."},
		{"slow, but alive", "example.com", 0, func(i *lab.Internet) { i.Router.Delay(900 * time.Millisecond) }, "It works, but slowly. Looking up the name took"},
		{"one that hangs", "example.com", 53, func(i *lab.Internet) {
			i.Silence("192.168.1.1:53")
			i.Prober.System = func(ctx context.Context, _ string) ([]netip.Addr, error) { <-ctx.Done(); return nil, ctx.Err() }
		}, "Your DNS server 192.168.1.1 does not answer."},
		{"broken signatures, no reason given", "bogus.example.com", 53, func(i *lab.Internet) {
			i.Record("bogus.example.com", lab.Record{Addrs: []string{"203.0.113.9"}, Bogus: true})
		}, "refuse to answer (the signatures do not check out)"},
		{"no public DNS either, but there is internet", "example.com", 53, func(i *lab.Internet) {
			i.Silence("192.168.1.1:53")
			i.Public.Refuse()
		}, "The internet itself is reachable."},
		{"an old address, now somebody else's", "example.com", 53, func(i *lab.Internet) {
			i.Router.Say("example.com", lab.Record{Addrs: []string{"198.51.100.9"}})
			i.Web("198.51.100.9:443", i.CA.Cert("parked.example.net"), lab.Status(200))
		}, "says 198.51.100.9, which has no valid certificate for it. 1.1.1.1 says 203.0.113.7, and that one works."},
		{"an old address, now something else", "https://example.com", 53, func(i *lab.Internet) {
			i.Router.Say("example.com", lab.Record{Addrs: []string{"198.51.100.9"}})
			i.Serve("198.51.100.9:443", redis)
		}, "says 198.51.100.9, which does not speak TLS properly."},

		// Connections.
		{"no internet, but the router remembers the name", "example.com", 1,
			silence("203.0.113.7:443", "203.0.113.7:80", "203.0.113.7:22", "1.1.1.1:443", "8.8.8.8:443"), "Your internet connection is down."},
		{"no internet, noticed by the self check", "", 1,
			silence("104.16.132.229:80", "1.1.1.1:443", "8.8.8.8:443"), "Your internet connection is down."},
		{"internet, but not to the server of the self check", "", 0,
			silence("104.16.132.229:80"), "Your internet connection works. Note cp.cloudflare.com does not answer, so this could not check for a login page."},
		{"dead in two ways", "https://example.net", 1, func(i *lab.Internet) {
			i.Name("example.net", "203.0.113.20", "203.0.113.21")
			i.Fail("203.0.113.20:443", syscall.ECONNREFUSED)
		}, "None of the addresses of example.net accepts connections on port 443 (203.0.113.20 and 203.0.113.21)."},
		{"SSH refused by the network", "ssh://git@gitlab.com", 1, func(i *lab.Internet) {
			i.Site("gitlab.com", "172.65.251.78", lab.Status(200))
		}, "in ~/.ssh/config: Host gitlab.com, Hostname altssh.gitlab.com, Port 443"},
		{"an address instead of a name", "203.0.113.7:5432", 1, nothing, "203.0.113.7 is up but refuses connections on that port: PostgreSQL is stopped"},
		{"no IPv6, which is fine", "example.net", 0, func(i *lab.Internet) {
			i.Site("example.net", "203.0.113.20", lab.Status(200))
			i.Name("example.net", "203.0.113.20", "2001:db8::20")
			i.Fail("[2001:db8::20]:443", syscall.ENETUNREACH)
			i.Fail("[2001:db8::20]:80", syscall.ENETUNREACH)
		}, "example.net works from here."},
		{"an app in a container that listens on localhost only", "localhost:3000", 1, func(i *lab.Internet) {
			i.Serve("127.0.0.1:3000", hangUpAfterHello)
			i.Up("::1")
		}, "make the app inside the container listen on 0.0.0.0"},
		{"Docker", "tcp://localhost:2375", 1, func(i *lab.Internet) { i.Up("127.0.0.1"); i.Up("::1") }, "start Docker"},
		{"Ollama", "http://localhost:11434", 1, func(i *lab.Internet) { i.Up("127.0.0.1"); i.Up("::1") }, "ollama serve"},

		// Certificates.
		{"an expired intermediate certificate", "example.com", 1, func(i *lab.Internet) {
			old := i.Authority(pkix.Name{CommonName: "R3"}, i.CA)
			cert := old.Cert("example.com")
			expired := i.CA.CertWith(func(c *x509.Certificate) {
				c.Subject.CommonName, c.IsCA, c.BasicConstraintsValid = "R3", true, true
				c.NotAfter = lab.Now.AddDate(0, 0, -3)
			}, "R3")
			cert.Certificate[1] = expired.Certificate[0]
			i.Web("203.0.113.7:443", cert, lab.Status(200))
		}, "“R3”, which the server sends along with its own certificate, ran out on 12 June 2026."},
		{"Kubernetes", "example.com", 1, certificate(func(c *x509.Certificate) {
			c.Subject.CommonName = "Kubernetes Ingress Controller Fake Certificate"
		}, "ingress.local"), "Kubernetes: check spec.tls, the ingress has no secret for this name"},
		{"Traefik", "example.com", 1, certificate(func(c *x509.Certificate) {
			c.Subject.CommonName, c.DNSNames = "TRAEFIK DEFAULT CERT", nil
		}, "x"), "The server shows a certificate for TRAEFIK DEFAULT CERT, not for example.com."},
		{"by address", "https://203.0.113.7", 1, nothing, "you connected to the address 203.0.113.7. This one is for example.com."},
		{"self-signed at home", "https://localhost:8443", 1, func(i *lab.Internet) {
			i.Web("127.0.0.1:8443", i.SelfSigned("localhost"), lab.Status(200))
			i.Up("::1")
		}, "create one that this machine trusts: mkcert localhost"},
		{"interception that this machine accepts", "example.com", 0, func(i *lab.Internet) {
			ca := i.Authority(pkix.Name{Organization: []string{"Zscaler Inc."}}, i.CA)
			i.Web("203.0.113.7:443", ca.Cert("example.com"), lab.Status(200))
		}, "Zscaler inspects your TLS traffic."},
		{"tomorrow is too late", "example.com", 0, certificate(func(c *x509.Certificate) { c.NotAfter = lab.Now.Add(30 * time.Hour) }, "example.com"),
			"The certificate expires tomorrow."},
		{"today is too late", "example.com", 0, certificate(func(c *x509.Certificate) { c.NotAfter = lab.Now.Add(3 * time.Hour) }, "example.com"),
			"The certificate expires within a day."},
		{"a slow clock", "example.com", 0, func(i *lab.Internet) {
			i.Prober.Now = func() time.Time { return lab.Now.Add(-3 * time.Hour) }
		}, "This machine is 3 hours behind."},

		// Proxies.
		{"a proxy that does not answer", "example.com", 1, func(i *lab.Internet) { i.UseProxy("http://192.168.1.8:3128") }, "Your proxy doesn't answer."},
		{"a proxy with TLS and no port", "example.com", 1, func(i *lab.Internet) {
			i.Site("proxy.example.com", "192.168.1.8", lab.Status(403))
			i.UseProxy("https://proxy.example.com")
		}, "HTTPS_PROXY points to https://proxy.example.com, which answers 403 Forbidden."},
		{"a proxy without a port", "example.com", 1, func(i *lab.Internet) {
			i.Proxy("192.168.1.8:80", http.StatusForbidden)
			i.UseProxy("http://192.168.1.8")
		}, "HTTPS_PROXY points to http://192.168.1.8, which answers 403 Forbidden."},
		{"the right password for the proxy", "example.com", 1, func(i *lab.Internet) {
			i.Web("192.168.1.8:3128", nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Proxy-Authorization") == "Basic YXBwOnMzY3JldA==" { // app:s3cret
					w.WriteHeader(http.StatusBadGateway)
				} else {
					w.WriteHeader(http.StatusProxyAuthRequired)
				}
			}))
			i.UseProxy("http://app:s3cret@192.168.1.8:3128")
		}, "HTTPS_PROXY points to http://192.168.1.8:3128, which answers 502 Bad Gateway."},
		{"SOCKS", "example.com", 0, func(i *lab.Internet) { i.UseProxy("socks5://127.0.0.1:1080") },
			"example.com works from here. Note Your proxy setting socks5://127.0.0.1:1080 was left out"},

		// Web servers.
		{"lawyers", "example.com", 0, func(i *lab.Internet) { i.Site("example.com", "203.0.113.7", lab.Status(451)) }, "blocked for legal reasons"},
		{"a pause nobody can read", "example.com", 1, func(i *lab.Internet) {
			i.Site("example.com", "203.0.113.7", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "soon")
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
		}, "it is overloaded or under maintenance. Who"},
	} {
		t.Run(c.about, func(t *testing.T) {
			t.Parallel()
			net := lab.New(t)
			c.world(net)
			got := run(net, "", strings.Fields(c.args)...)
			expect(t, got, c.exit, c.want)
			if strings.Contains(got.stdout, "s3cret") {
				t.Error("the password is in the report")
			}
		})
	}
}

// TestPlatforms is not parallel, because it pretends to be on other systems.
func TestPlatforms(t *testing.T) {
	defer func(before string) { verdict.Platform = before }(verdict.Platform)
	net := lab.New(t)
	net.Router.Fail()
	silent := lab.New(t)
	silent.Silence("192.168.1.1:53")
	silent.Prober.Timeout = 200 * time.Millisecond
	wrong := lab.New(t)
	wrong.Prober.Now = func() time.Time { return lab.Now.AddDate(1, 0, 0) }
	for platform, want := range map[string][3]string{
		"linux":   {"resolvectl flush-caches", "restart the router, or reconnect the VPN", "sudo timedatectl set-ntp true"},
		"darwin":  {"sudo killall -HUP mDNSResponder", "networksetup -setdnsservers Wi-Fi 1.1.1.1", "sudo sntp -sS time.apple.com"},
		"windows": {"ipconfig /flushdns", "restart the router, or reconnect the VPN", "w32tm /resync"},
		"wsl":     {"resolvectl flush-caches", "restart WSL, from Windows: wsl --shutdown", "sudo hwclock -s"},
	} {
		verdict.Platform = platform
		expect(t, run(net, "", "example.com"), 53, want[0])
		expect(t, run(silent, "", "example.com"), 53, want[1])
		expect(t, run(wrong, "", "example.com"), 1, want[2])
	}
}

// TestForgivingSystem covers what only happens on macOS and Windows: their own
// verifier fetches a certificate that the server forgot.
func TestForgivingSystem(t *testing.T) {
	site, err := target.Parse("example.com")
	if err != nil {
		t.Fatal(err)
	}
	leaf := lab.New(t).CA.Cert("example.com").Leaf
	addr := netip.MustParseAddrPort("203.0.113.7:443")
	v := verdict.Judge(&probe.Facts{
		Target: site,
		DNS:    probe.DNS{System: dns.Answer{Status: dns.OK, Addrs: []netip.Addr{addr.Addr()}}},
		TCP:    []probe.Dial{{Addr: addr}},
		TLS:    &probe.TLS{Version: tls.VersionTLS13, Chain: []*x509.Certificate{leaf}, Missing: true},
		HTTP:   &probe.HTTP{Hops: []string{"https://example.com/"}, Status: 200},
	}, lab.Now)
	if v.Code != "cert-incomplete-chain" || !v.Works || v.Headline != "It's not DNS. It works here, but not everywhere." {
		t.Errorf("got %+v", v)
	}
}
