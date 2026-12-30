package tests

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
	"github.com/bartlomiejBabij-dev/isitdns/tests/lab"
)

// scenario is one way for a connection to fail, or to work with a catch.
type scenario struct {
	code  string // the verdict it has to lead to
	exit  int
	about string // for docs/verdicts.md
	args  string // what the user types after isitdns
	shell string // or the whole command, if something is piped into it
	stdin string // and what that something prints
	world func(*lab.Internet)
}

const mongo = "cluster0-shard-00-00.ab1cd.mongodb.net"

// What npm and git print when they cannot connect.
const (
	npmError = `npm error code ENOTFOUND
npm error syscall getaddrinfo
npm error errno ENOTFOUND
npm error network request to https://npm.acme.internal/left-pad failed, reason: getaddrinfo ENOTFOUND npm.acme.internal
npm error network This is a problem related to network connectivity.
npm error network In most cases you are behind a proxy or have bad network settings.
npm error network
npm error network If you are behind a proxy, please make sure that the
npm error network 'proxy' config is set properly.  See: 'npm help config'
`
	gitError = `ssh: connect to host github.com port 22: Connection timed out
fatal: Could not read from remote repository.

Please make sure you have the correct access rights
and the repository exists.
`
)

// chapter is a part of docs/verdicts.md.
type chapter struct {
	title     string
	scenarios []scenario
}

// chapters cover every verdict there is; TestEveryVerdictHasAScenario checks
// that.
var chapters = []chapter{{"It's DNS", []scenario{
	{code: "not-registered", exit: 53, about: "The domain does not exist, often because of a typo.",
		args: "gihtub.com", world: func(*lab.Internet) {}},
	{code: "no-such-record", exit: 53, about: "The domain exists, this name in it does not.",
		args: "staging.example.com", world: func(*lab.Internet) {}},
	{code: "no-such-tld", exit: 53, about: "The ending does not exist.",
		args: "https://example.con/login", world: func(*lab.Internet) {}},
	{code: "no-address", exit: 53, about: "The name exists, but it has no address.",
		args: "mail.example.com", world: func(i *lab.Internet) { i.Record("mail.example.com", lab.Record{}) }},
	{code: "dangling-alias", exit: 53, about: "A CNAME record points to something that was deleted.",
		args: "docs.example.com", world: func(i *lab.Internet) {
			i.Register("github.io")
			i.Record("docs.example.com", lab.Record{Alias: "acme-docs.github.io"})
		}},
	{code: "no-such-name", exit: 53, about: "Nobody knows the name, and nobody says more.",
		args: "--private wiki.example.com", world: func(i *lab.Internet) {
			i.Router.Say("wiki.example.com", lab.Record{RCode: dns.RCodeNXDomain})
		}},
	{code: "short-name", exit: 53, about: "A service name from Docker Compose or Kubernetes, used outside of it.",
		args: "postgres://app:secret@db:5432/shop", world: func(*lab.Internet) {}},
	{code: "private-name", exit: 53, about: "An internal name, without the VPN.",
		args: "https://wiki.corp/start", world: func(*lab.Internet) {}},
	{code: "private-name", exit: 53, about: "The company's package registry, without the VPN.",
		shell: "npm install 2>&1 | isitdns", stdin: npmError, world: func(*lab.Internet) {}},
	{code: "private-name", exit: 53, about: "A device in the local network that is not there.",
		args: "printer.local", world: func(*lab.Internet) {}},
	{code: "resolver-outdated", exit: 53, about: "Your DNS server still remembers that the name did not exist.",
		args: "api.example.com", world: func(i *lab.Internet) {
			i.Site("api.example.com", "203.0.113.20", lab.Status(200))
			i.Router.Say("api.example.com", lab.Record{RCode: dns.RCodeNXDomain})
		}},
	{code: "wrong-address", exit: 53, about: "Your DNS server hands out an old address.",
		args: "shop.example.com", world: func(i *lab.Internet) {
			i.Site("shop.example.com", "203.0.113.20", lab.Status(200))
			i.Router.Say("shop.example.com", lab.Record{Addrs: []string{"198.51.100.9"}})
		}},
	{code: "dns-blocked", exit: 53, about: "A filter such as Pi-hole blocks the name.",
		args: "telemetry.example.com", world: func(i *lab.Internet) {
			i.Site("telemetry.example.com", "203.0.113.20", lab.Status(200))
			i.Router.Say("telemetry.example.com", lab.Record{Addrs: []string{"0.0.0.0", "::"}})
		}},
	{code: "resolver-down", exit: 53, about: "Your DNS server is dead.",
		args: "example.com", world: func(i *lab.Internet) { i.Silence("192.168.1.1:53") }},
	{code: "resolver-down", exit: 53, about: "The DNS service of your own machine is dead.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Prober.Configured = []dns.Server{{Addr: "127.0.0.53:53"}}
			i.Up("127.0.0.53")
		}},
	{code: "resolver-failing", exit: 53, about: "Your DNS server cannot look up the name, others can.",
		args: "example.com", world: func(i *lab.Internet) { i.Router.Fail() }},
	{code: "nameservers-down", exit: 53, about: "The name servers of the domain are broken.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Record("example.com", lab.Record{RCode: dns.RCodeServFail, Reason: 22})
		}},
	{code: "dnssec-broken", exit: 53, about: "The domain's DNSSEC signatures are broken.",
		args: "dnssec-failed.org", world: func(i *lab.Internet) {
			i.Record("dnssec-failed.org", lab.Record{Addrs: []string{"203.0.113.44"}, Bogus: true, Reason: 9})
		}},
	{code: "no-srv-record", exit: 53, about: "Your DNS server cannot handle the SRV record behind mongodb+srv://.",
		args: "mongodb+srv://cluster0.ab1cd.mongodb.net/shop", world: func(i *lab.Internet) {
			i.Record("_mongodb._tcp.cluster0.ab1cd.mongodb.net", lab.Record{Servers: []dns.Service{
				{Host: mongo, Port: 27017}, {Host: "cluster0-shard-00-01.ab1cd.mongodb.net", Port: 27017}}})
			i.Router.Say("_mongodb._tcp.cluster0.ab1cd.mongodb.net", lab.Record{RCode: dns.RCodeNXDomain})
		}},
	{code: "no-srv-record", exit: 53, about: "The cluster behind mongodb+srv:// does not exist.",
		args: "mongodb+srv://cluster9.ab1cd.mongodb.net", world: func(*lab.Internet) {}},
	{code: "slow-dns", exit: 0, about: "The first DNS server is dead, so every lookup waits for it.",
		args: "example.com", world: func(i *lab.Internet) {
			i.AddDNS("192.168.1.2")
			i.Silence("192.168.1.2:53")
		}},
}}, {"It's not DNS, it's this machine", []scenario{
	{code: "offline", exit: 1, about: "No network at all.",
		args: "example.com", world: (*lab.Internet).Offline},
	{code: "no-internet", exit: 1, about: "The router is there, the internet is not.",
		args: "", world: (*lab.Internet).Unplug},
	{code: "login-page", exit: 1, about: "A hotel or train network wants you to sign in.",
		args: "", world: func(i *lab.Internet) {
			i.Web("104.16.132.229:80", nil, http.RedirectHandler("http://login.hotel.example/", http.StatusFound))
		}},
	{code: "hosts-file", exit: 1, about: "A forgotten line in the hosts file.",
		args: "example.com", world: func(i *lab.Internet) { i.Pin("example.com", "10.0.0.5") }},
	{code: "hosts-file", exit: 1, about: "An ad blocker that works with the hosts file.",
		args: "example.com", world: func(i *lab.Internet) { i.Pin("example.com", "0.0.0.0") }},
	{code: "port-closed", exit: 1, about: "The service on your own machine is not running.",
		args: "localhost:5432", world: func(i *lab.Internet) { i.Up("127.0.0.1"); i.Up("::1") }},
	{code: "port-closed", exit: 1, about: "An error page that keeps quiet about the port.",
		args: "localhost refused to connect.", world: func(i *lab.Internet) { i.Up("127.0.0.1"); i.Up("::1") }},
	{code: "localhost-family", exit: 0, about: "The server listens on one of the two localhosts only.",
		args: "localhost:3000", world: func(i *lab.Internet) {
			i.Web("[::1]:3000", nil, lab.Status(200))
			i.Up("127.0.0.1")
		}},
	{code: "hangs-up", exit: 1, about: "The port of a container is published, but nothing listens inside.",
		args: "localhost:5432", world: func(i *lab.Internet) {
			i.Serve("127.0.0.1:5432", func(net.Conn) {})
			i.Serve("[::1]:5432", func(net.Conn) {})
		}},
	{code: "port-taken", exit: 1, about: "The AirPlay Receiver of macOS occupies the port.",
		args: "localhost:5000", world: func(i *lab.Internet) {
			airplay := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Server", "AirTunes/870.14.1")
				w.WriteHeader(http.StatusForbidden)
			})
			i.Web("127.0.0.1:5000", nil, airplay)
			i.Web("[::1]:5000", nil, airplay)
		}},
	{code: "blocked-locally", exit: 1, about: "A firewall or sandbox on your machine forbids the connection.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Fail("203.0.113.7:443", syscall.EACCES)
			i.Fail("203.0.113.7:80", syscall.EACCES)
		}},
	{code: "clock", exit: 1, about: "Your clock is wrong, so good certificates look expired.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Prober.Now = func() time.Time { return lab.Now.AddDate(1, 0, 0) }
		}},
	{code: "clock-skew", exit: 0, about: "Your clock is a bit off.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Prober.Now = func() time.Time { return lab.Now.Add(47 * time.Minute) }
		}},
	{code: "atlas-access-list", exit: 1, about: "MongoDB Atlas does not know your address.",
		args: "mongodb+srv://cluster0.ab1cd.mongodb.net/shop", world: func(i *lab.Internet) {
			i.Record("_mongodb._tcp.cluster0.ab1cd.mongodb.net", lab.Record{Servers: []dns.Service{{Host: mongo, Port: 27017}}})
			i.Name(mongo, "203.0.113.30")
			i.Serve("203.0.113.30:27017", alert(80))
		}},
}}, {"It's not DNS, it's your network", []scenario{
	{code: "private-address", exit: 1, about: "The server lives in a private network, and you are not in it.",
		args: "postgres://db.example.com/shop", world: func(i *lab.Internet) { i.Name("db.example.com", "10.20.30.40") }},
	{code: "ipv6-only", exit: 1, about: "The server has only an IPv6 address, and you have only IPv4.",
		args: "example.net", world: func(i *lab.Internet) {
			i.Name("example.net", "2001:db8::7")
			i.Fail("[2001:db8::7]:443", syscall.ENETUNREACH)
			i.Fail("[2001:db8::7]:80", syscall.ENETUNREACH)
		}},
	{code: "ipv6-broken", exit: 0, about: "Your network offers IPv6 that leads nowhere.",
		args: "example.net", world: func(i *lab.Internet) {
			i.Site("example.net", "203.0.113.20", lab.Status(200))
			i.Name("example.net", "203.0.113.20", "2001:db8::7")
		}},
	{code: "no-route", exit: 1, about: "Your network does not know the way.",
		args: "198.51.100.9:22", world: func(i *lab.Internet) { i.Fail("198.51.100.9:22", syscall.EHOSTUNREACH) }},
	{code: "ssh-blocked", exit: 1, about: "The office or hotel network blocks SSH, so git cannot reach GitHub.",
		shell: "git push 2>&1 | isitdns", stdin: gitError, world: func(i *lab.Internet) {
			i.Site("github.com", "140.82.121.4", lab.Status(200))
			i.Silence("140.82.121.4:22")
		}},
	{code: "smtp-blocked", exit: 1, about: "Providers block the port that spammers love.",
		args: "smtp://mail.example.com", world: func(i *lab.Internet) { i.Name("mail.example.com", "203.0.113.25") }},
	{code: "tls-filtered", exit: 1, about: "A firewall cuts the connection when it sees the name of the site.",
		args: "news.example.com", world: func(i *lab.Internet) {
			i.Name("news.example.com", "203.0.113.20")
			i.WebTLS("203.0.113.20:443", &tls.Config{
				Certificates: []tls.Certificate{*i.CA.Cert("news.example.com")},
				GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					if hello.ServerName == "news.example.com" {
						hello.Conn.Close()
						return nil, errors.New("censored")
					}
					return nil, nil // go on as usual
				},
			}, lab.Status(200))
		}},
	{code: "tls-timeout", exit: 1, about: "The connection opens and then freezes, typical for a VPN with the wrong MTU.",
		args: "example.com", world: func(i *lab.Internet) { i.Serve("203.0.113.7:443", swallow) }},
	{code: "tls-intercepted", exit: 1, about: "The company's proxy re-signs all traffic, and your tools do not trust it.",
		args: "example.com", world: func(i *lab.Internet) {
			zscaler := i.Authority(pkix.Name{Organization: []string{"Zscaler Inc."}, CommonName: "Zscaler Intermediate Root CA"}, nil)
			i.Web("203.0.113.7:443", zscaler.Cert("example.com"), lab.Status(200))
		}},
	{code: "proxy-down", exit: 1, about: "The proxy from your settings is not running.",
		args: "example.com", world: func(i *lab.Internet) { i.UseProxy("http://127.0.0.1:8080"); i.Up("127.0.0.1") }},
	{code: "proxy-unknown", exit: 1, about: "The proxy from your settings exists only in the office.",
		args: "example.com", world: func(i *lab.Internet) { i.UseProxy("http://proxy.corp:3128") }},
	{code: "proxy-login", exit: 1, about: "The proxy wants a password, seen through plain http://.",
		args: "http://example.com", world: func(i *lab.Internet) { i.Proxy("192.168.1.8:3128", http.StatusProxyAuthRequired) }},
	{code: "proxy-login", exit: 1, about: "The proxy wants a password.",
		args: "example.com", world: func(i *lab.Internet) { i.Proxy("192.168.1.8:3128", http.StatusProxyAuthRequired) }},
	{code: "proxy-refuses", exit: 1, about: "The proxy does not allow the site.",
		args: "example.com", world: func(i *lab.Internet) { i.Proxy("192.168.1.8:3128", http.StatusForbidden) }},
	{code: "proxy-no-way", exit: 1, about: "The proxy cannot get there either.",
		args: "example.com", world: func(i *lab.Internet) { i.Proxy("192.168.1.8:3128", http.StatusBadGateway) }},
}}, {"It's not DNS, it's the server", []scenario{
	{code: "port-closed", exit: 1, about: "The machine is up, the service is not.",
		args: "example.com:8080", world: func(*lab.Internet) {}},
	{code: "port-filtered", exit: 1, about: "A firewall in front of the server drops the traffic.",
		args: "postgres://example.com/shop", world: func(i *lab.Internet) { i.Silence("203.0.113.7:5432") }},
	{code: "no-answer", exit: 1, about: "The server is off.",
		args: "example.net", world: func(i *lab.Internet) { i.Name("example.net", "198.51.100.9") }},
	{code: "flaky", exit: 0, about: "One of several addresses is dead.",
		args: "example.net", world: func(i *lab.Internet) {
			i.Site("example.net", "203.0.113.20", lab.Status(200))
			i.Name("example.net", "203.0.113.20", "203.0.113.21")
		}},
	{code: "hangs-up", exit: 1, about: "The server drops everybody at the door.",
		args: "ssh://git.example.com", world: func(i *lab.Internet) {
			i.Name("git.example.com", "203.0.113.20")
			i.Serve("203.0.113.20:22", func(net.Conn) {})
		}},
	{code: "cert-expired", exit: 1, about: "The certificate has expired.",
		args: "expired.badssl.com", world: func(i *lab.Internet) {
			i.Name("expired.badssl.com", "104.154.89.105")
			comodo := i.Authority(pkix.Name{Organization: []string{"COMODO CA Limited"}, CommonName: "COMODO RSA Domain Validation Secure Server CA"}, i.CA)
			i.Web("104.154.89.105:443", comodo.CertWith(func(c *x509.Certificate) {
				c.NotBefore = time.Date(2015, time.April, 9, 0, 0, 0, 0, time.UTC)
				c.NotAfter = time.Date(2015, time.April, 12, 23, 59, 59, 0, time.UTC)
			}, "*.badssl.com", "badssl.com"), lab.Status(200))
		}},
	{code: "cert-expiring", exit: 0, about: "The certificate is about to expire.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Web("203.0.113.7:443", i.CA.CertWith(func(c *x509.Certificate) { c.NotAfter = lab.Now.AddDate(0, 0, 9) }, "example.com"), lab.Status(200))
		}},
	{code: "cert-not-yet-valid", exit: 1, about: "The certificate was installed too early.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Web("203.0.113.7:443", i.CA.CertWith(func(c *x509.Certificate) { c.NotBefore = lab.Now.AddDate(0, 0, 3) }, "example.com"), lab.Status(200))
		}},
	{code: "cert-wrong-host", exit: 1, about: "The certificate belongs to another name.",
		args: "https://example.com", world: func(i *lab.Internet) {
			i.Web("203.0.113.7:443", i.CA.Cert("www.example.com"), lab.Status(200))
		}},
	{code: "cert-self-signed", exit: 1, about: "The certificate vouches for itself.",
		args: "example.com", world: func(i *lab.Internet) { i.Web("203.0.113.7:443", i.SelfSigned("example.com"), lab.Status(200)) }},
	{code: "cert-unknown-ca", exit: 1, about: "The certificate comes from an authority this machine does not know.",
		args: "example.com", world: func(i *lab.Internet) {
			acme := i.Authority(pkix.Name{Organization: []string{"Acme Corp"}, CommonName: "Acme Issuing CA 2"}, nil)
			i.Web("203.0.113.7:443", acme.Cert("example.com"), lab.Status(200))
		}},
	{code: "cert-incomplete-chain", exit: 1, about: "The server sends only half of its certificate, so browsers work and curl does not.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Site("ca.example.net", "203.0.113.80", lab.Status(404))
			i.Web("203.0.113.80:80", nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(i.CA.DER()) }))
			cert := i.CA.CertWith(func(c *x509.Certificate) { c.IssuingCertificateURL = []string{"http://ca.example.net/r11.crt"} }, "example.com")
			cert.Certificate = cert.Certificate[:1]
			i.Web("203.0.113.7:443", cert, lab.Status(200))
		}},
	{code: "tls-too-old", exit: 1, about: "The server only speaks a version of TLS that nobody accepts any more.",
		args: "example.com", world: func(i *lab.Internet) {
			i.WebTLS("203.0.113.7:443", &tls.Config{Certificates: []tls.Certificate{*i.CA.Cert("example.com")},
				MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}, lab.Status(200))
		}},
	{code: "tls-cut", exit: 1, about: "The server hangs up when encryption starts.",
		args: "example.com", world: func(i *lab.Internet) { i.Serve("203.0.113.7:443", hangUpAfterHello) }},
	{code: "tls-rejected", exit: 1, about: "The server refuses to encrypt.",
		args: "example.com", world: func(i *lab.Internet) { i.Serve("203.0.113.7:443", alert(40)) }},
	{code: "plain-http", exit: 1, about: "https:// was used on a port that speaks http://.",
		args: "https://example.com:8080/health", world: func(i *lab.Internet) { i.Web("203.0.113.7:8080", nil, lab.Status(200)) }},
	{code: "needs-https", exit: 1, about: "http:// was used on a port that speaks https://.",
		args: "http://example.com:8443/health", world: func(i *lab.Internet) {
			i.Web("203.0.113.7:8443", i.CA.Cert("example.com"), lab.Status(200))
		}},
	{code: "not-tls", exit: 1, about: "Encryption is switched on for a service that has none.",
		args: "rediss://cache.example.com:6379", world: func(i *lab.Internet) {
			i.Name("cache.example.com", "203.0.113.20")
			i.Serve("203.0.113.20:6379", redis)
		}},
	{code: "no-https", exit: 0, about: "The site has no HTTPS.",
		args: "example.net", world: func(i *lab.Internet) {
			i.Name("example.net", "203.0.113.20")
			i.Web("203.0.113.20:80", nil, lab.Status(200))
		}},
	{code: "client-cert", exit: 1, about: "The server wants a certificate from you, too.",
		args: "example.com", world: func(i *lab.Internet) {
			i.WebTLS("203.0.113.7:443", &tls.Config{Certificates: []tls.Certificate{*i.CA.Cert("example.com")},
				ClientAuth: tls.RequireAnyClientCert}, lab.Status(200))
		}},
	{code: "redirect-loop", exit: 1, about: "http:// and https:// redirect to each other.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Site("example.com", "203.0.113.7", http.RedirectHandler("http://example.com/", http.StatusMovedPermanently))
			i.Web("203.0.113.7:80", nil, http.RedirectHandler("https://example.com/", http.StatusMovedPermanently))
		}},
	{code: "no-response", exit: 1, about: "The application hangs.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Site("example.com", "203.0.113.7", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		}},
	{code: "empty-reply", exit: 1, about: "The application crashes on every request.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Site("example.com", "203.0.113.7", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
		}},
	{code: "bad-response", exit: 1, about: "The port belongs to something that is no web server.",
		args: "http://cache.example.com:6379", world: func(i *lab.Internet) {
			i.Name("cache.example.com", "203.0.113.20")
			i.Serve("203.0.113.20:6379", redis)
		}},
	{code: "bad-gateway", exit: 1, about: "nginx runs, the application behind it does not.",
		args: "https://example.com/api/orders?token=secret", world: func(i *lab.Internet) { i.Site("example.com", "203.0.113.7", lab.Status(502)) }},
	{code: "unavailable", exit: 1, about: "The server is overloaded or being updated.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Site("example.com", "203.0.113.7", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "120")
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
		}},
	{code: "cloudflare-error", exit: 1, about: "Cloudflare works, the server behind it does not.",
		args: "example.com", world: func(i *lab.Internet) { i.Site("example.com", "203.0.113.7", lab.Status(522)) }},
	{code: "server-error", exit: 1, about: "The application has a bug.",
		args: "example.com", world: func(i *lab.Internet) { i.Site("example.com", "203.0.113.7", lab.Status(500)) }},
	{code: "slow-server", exit: 0, about: "The application takes ages.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Prober.Timeout = 5 * time.Second
			i.Site("example.com", "203.0.113.7", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				time.Sleep(3200 * time.Millisecond)
				w.WriteHeader(http.StatusOK)
			}))
		}},
}}, {"It's not DNS, it's the request", []scenario{
	{code: "http-401", exit: 0, about: "The server wants credentials.",
		args: "https://example.com/v1/models", world: func(i *lab.Internet) { i.Site("example.com", "203.0.113.7", lab.Status(401)) }},
	{code: "http-403", exit: 0, about: "A bot check stands in the way.",
		args: "example.com", world: func(i *lab.Internet) {
			i.Site("example.com", "203.0.113.7", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Cf-Mitigated", "challenge")
				w.WriteHeader(http.StatusForbidden)
			}))
		}},
	{code: "http-404", exit: 0, about: "The page does not exist.",
		args: "https://example.com/typo", world: func(i *lab.Internet) { i.Site("example.com", "203.0.113.7", lab.Status(404)) }},
	{code: "http-429", exit: 0, about: "You asked too often.",
		args: "https://example.com/v1/chat", world: func(i *lab.Internet) {
			i.Site("example.com", "203.0.113.7", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", lab.Now.Add(30*time.Second).Format(http.TimeFormat))
				w.WriteHeader(http.StatusTooManyRequests)
			}))
		}},
}}, {"It works", []scenario{
	{code: "ok", exit: 0, about: "Nothing is wrong.",
		args: "example.com", world: func(*lab.Internet) {}},
	{code: "ok", exit: 0, about: "Nothing is wrong with your connection.",
		args: "", world: func(*lab.Internet) {}},
}}}

func allScenarios() []scenario {
	var all []scenario
	for _, c := range chapters {
		all = append(all, c.scenarios...)
	}
	return all
}

// alert is a TLS server that answers every handshake with an error.
func alert(code byte) func(net.Conn) {
	return func(conn net.Conn) {
		conn.Read(make([]byte, 4096))
		conn.Write([]byte{21, 3, 3, 0, 2, 2, code})
	}
}

func hangUpAfterHello(conn net.Conn) { conn.Read(make([]byte, 4096)) }

func swallow(conn net.Conn) { io.Copy(io.Discard, conn) }

// says is a server that introduces itself, as SSH and SMTP do.
func says(text string) func(net.Conn) {
	return func(conn net.Conn) { io.WriteString(conn, text) }
}

// redis answers like the real one when it is spoken to in the wrong protocol.
func redis(conn net.Conn) {
	conn.Read(make([]byte, 4096))
	io.WriteString(conn, "-ERR wrong number of arguments for 'get' command\r\n")
}
