package verdict

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/probe"
)

func judgeTLS(f *probe.Facts, now time.Time) Verdict {
	t, host := f.TLS, f.Target.Display
	if f.Elsewhere != nil {
		trouble := "has no valid certificate for it"
		if t.Bad == nil {
			trouble = "does not speak TLS properly"
		}
		return wrongAddress(f, trouble)
	}

	switch t.Problem {
	case probe.CertExpired, probe.CertNotYetValid:
		return judgeDates(f, now)

	case probe.CertWrongHost:
		return wrongHost(f)

	case probe.CertSelfSigned:
		if vendor := interceptor(t.Chain); vendor != "" {
			return intercepted(vendor)
		}
		if f.Target.IsLoopback() || f.Target.IsPrivateName() {
			return notDNS("cert-self-signed", "The certificate is self-signed.",
				"No authority vouches for it, so programs refuse to trust it.", You,
				"create one that this machine trusts: mkcert "+host)
		}
		return notDNS("cert-self-signed", "The certificate is self-signed.",
			"No authority vouches for it, so programs refuse to trust it.", Server,
			"get a free certificate, for example with certbot or Caddy")

	case probe.CertIncomplete:
		return notDNS("cert-incomplete-chain", "The server forgot half of its certificate.",
			fmt.Sprintf("It does not send the intermediate certificate “%s”. Browsers quietly fetch it; curl, Python, Node and Java do not.", t.Chain[0].Issuer.CommonName),
			Server, "configure the full chain on the server (fullchain.pem, not cert.pem)")

	case probe.CertUnknownCA:
		if vendor := interceptor(t.Chain); vendor != "" {
			return intercepted(vendor)
		}
		return notDNS("cert-unknown-ca", "This machine doesn't trust the certificate.",
			fmt.Sprintf("It was issued by “%s”, which is not on this machine's list of authorities.", issuerName(t.Chain[0])), You,
			"if it is your company's, install its root certificate on this machine",
			"public site? then be careful: someone may be reading along")

	case probe.TLSTooOld:
		what := "only offers ciphers that modern programs refuse"
		if t.Version < tls.VersionTLS12 {
			what = "only speaks " + tls.VersionName(t.Version) + ", which modern programs refuse"
		}
		return notDNS("tls-too-old", "The server's encryption is outdated.",
			"It "+what+".", Server, "turn on TLS 1.2 and 1.3 on the server")

	case probe.PlainHTTP:
		plain := f.Target
		plain.TLS, plain.Scheme = false, "http"
		return notDNS("plain-http", "There is no HTTPS on that port.",
			fmt.Sprintf("Port %d of %s speaks plain HTTP.", f.Target.Port, host), You,
			"use "+strings.TrimSuffix(plain.URL(), "/"))

	case probe.NotTLS:
		return notDNS("not-tls", fmt.Sprintf("Port %d doesn't speak TLS.", f.Target.Port),
			"The server answers, but not with an encrypted connection.", You,
			"turn TLS off in the connection settings, or on in the server")

	case probe.TLSFiltered:
		return notDNS("tls-filtered", "Something on the way blocks this site by name.",
			fmt.Sprintf("The server answers as long as nobody mentions “%s”. As soon as the name comes up, the connection dies. Firewalls and censors work like that.", host),
			Network, "try another network or a VPN")

	case probe.TLSTimeout:
		return notDNS("tls-timeout", "The connection freezes when encryption starts.",
			"The port is open, but the TLS handshake gets no answer. On a VPN, that usually means its packets are too large (MTU).", Network,
			"on a VPN: lower its MTU to 1280", "otherwise: check the server, it may be overloaded")

	case probe.TLSCut:
		return notDNS("tls-cut", "The connection is cut when encryption starts.",
			"The port is open, but the other side hangs up during the TLS handshake. A firewall can do that, or a load balancer without a working backend.", Server,
			"check the web server or load balancer behind port "+fmt.Sprint(f.Target.Port), "or try another network, in case yours filters it")
	}
	if strings.HasSuffix(f.Target.Host, ".mongodb.net") {
		return notDNS("atlas-access-list", "MongoDB Atlas doesn't let your address in.",
			"Atlas cuts off everybody who is not on the project's IP access list, with an error that looks like a TLS problem.", "whoever manages the Atlas project",
			"add your address in Atlas: Network Access > Add IP Address")
	}
	return notDNS("tls-rejected", "The server refuses the encrypted connection.",
		fmt.Sprintf("It says: %s.", strings.TrimPrefix(strings.TrimPrefix(t.Err, "remote error: "), "tls: ")), Server,
		"check that the server has a certificate for "+host, "and that its TLS settings are sane")
}

func judgeDates(f *probe.Facts, now time.Time) Verdict {
	t := f.TLS
	bad := t.Bad
	realNow := now.Add(-t.ClockOff)
	if t.ClockOff.Abs() > clockTolerance && realNow.After(bad.NotBefore) && realNow.Before(bad.NotAfter) {
		return notDNS("clock", "It's your clock.",
			fmt.Sprintf("This machine believes it is %s, but it is %s. That makes good certificates look bad.", date(now), date(realNow)),
			You, syncClock())
	}
	if t.Problem == probe.CertNotYetValid {
		return notDNS("cert-not-yet-valid", "The certificate isn't valid yet.",
			fmt.Sprintf("It starts to count %s, on %s.", in(bad.NotBefore.Sub(now)), date(bad.NotBefore)), Server,
			"wait, or install the previous certificate on the server")
	}
	if bad != t.Chain[0] {
		return notDNS("cert-expired", "An intermediate certificate has expired.",
			fmt.Sprintf("“%s”, which the server sends along with its own certificate, ran out on %s.", bad.Subject.CommonName, date(bad.NotAfter)), Server,
			"install the current chain from the certificate authority")
	}
	return notDNS("cert-expired", "The certificate has expired.",
		fmt.Sprintf("It ran out %s ago, on %s.", span(now.Sub(bad.NotAfter)), date(bad.NotAfter)), Server, renew(bad))
}

func wrongHost(f *probe.Facts) Verdict {
	cert, host := f.TLS.Chain[0], f.Target.Display
	names := cert.DNSNames
	if len(names) == 0 && cert.Subject.CommonName != "" {
		names = []string{cert.Subject.CommonName}
	}
	if _, isIP := f.Target.IP(); isIP {
		why := fmt.Sprintf("Certificates are issued for names, and you connected to the address %s.", host)
		if len(names) > 0 {
			why += fmt.Sprintf(" This one is for %s.", listOf(names))
		}
		return notDNS("cert-wrong-host", "The certificate doesn't cover the address.", why, You, "connect by name instead")
	}

	fix := "add " + host + " to the certificate, or check that the server is set up for this name"
	switch cn := cert.Subject.CommonName; {
	case strings.Contains(cn, "Kubernetes Ingress Controller Fake Certificate"):
		fix = "Kubernetes: check spec.tls, the ingress has no secret for this name"
	case cn == "TRAEFIK DEFAULT CERT":
		fix = "Traefik: check the Host rule and the certificate resolver of the router"
	}
	for _, better := range []string{"www." + f.Target.Host, strings.TrimPrefix(f.Target.Host, "www.")} {
		if better != f.Target.Host && cert.VerifyHostname(better) == nil {
			fix = "use " + better + ", or add " + host + " to the certificate"
			break
		}
	}
	shown := "an unnamed site"
	if len(names) > 0 {
		shown = listOf(names)
	}
	return notDNS("cert-wrong-host", "The certificate belongs to another site.",
		fmt.Sprintf("The server shows a certificate for %s, not for %s.", shown, host), Server, fix)
}

func intercepted(vendor string) Verdict {
	return notDNS("tls-intercepted", upperFirst(vendor)+" is reading along.",
		fmt.Sprintf("The certificate was made by %s, not by the site. Your browser was told to accept that; this machine's command-line tools were not.", vendor),
		Network, "get the root certificate from your IT department and install it",
		"then set NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE or SSL_CERT_FILE to it")
}

// interceptors maps a part of the issuer's name to a program that decrypts
// other people's traffic, with or without their consent.
var interceptors = []struct{ sign, name string }{
	{"zscaler", "Zscaler"}, {"netskope", "Netskope"}, {"fortinet", "Fortinet"}, {"fortigate", "FortiGate"},
	{"palo alto", "Palo Alto Networks"}, {"cisco umbrella", "Cisco Umbrella"}, {"blue coat", "Blue Coat"},
	{"sophos", "Sophos"}, {"check point", "Check Point"}, {"barracuda", "Barracuda"}, {"watchguard", "WatchGuard"},
	{"forcepoint", "Forcepoint"}, {"websense", "Websense"}, {"mcafee web gateway", "McAfee Web Gateway"},
	{"skyhigh", "Skyhigh Security"}, {"sonicwall", "SonicWall"}, {"iboss", "iboss"},
	{"gateway ca - cloudflare", "Cloudflare Gateway"}, {"cloudflare for teams", "Cloudflare Gateway"},
	{"kaspersky", "Kaspersky"}, {"avast", "Avast"}, {"avg web", "AVG"}, {"eset ssl", "ESET"},
	{"bitdefender", "Bitdefender"}, {"adguard", "AdGuard"}, {"mitmproxy", "mitmproxy"},
	{"charles proxy", "Charles Proxy"}, {"portswigger", "Burp Suite"}, {"fiddler", "Fiddler"},
	{"proxyman", "Proxyman"}, {"http toolkit", "HTTP Toolkit"}, {"zed attack proxy", "OWASP ZAP"},
	// Home-made authorities usually say what they are for.
	{"interception", "a TLS proxy"}, {"ssl inspection", "a TLS proxy"}, {"tls inspection", "a TLS proxy"},
	{"decryption", "a TLS proxy"}, {"proxy ca", "a TLS proxy"}, {"web gateway", "a TLS proxy"},
	{"egress gateway", "a TLS proxy"},
}

func interceptor(chain []*x509.Certificate) string {
	for _, c := range chain {
		issuer := strings.ToLower(strings.Join(slices.Concat(c.Issuer.Organization, c.Issuer.OrganizationalUnit, []string{c.Issuer.CommonName}), " "))
		for _, i := range interceptors {
			if strings.Contains(issuer, i.sign) {
				return i.name
			}
		}
	}
	return ""
}

func issuerName(c *x509.Certificate) string {
	if len(c.Issuer.Organization) > 0 {
		return c.Issuer.Organization[0]
	}
	if c.Issuer.CommonName != "" {
		return c.Issuer.CommonName
	}
	return "an unnamed authority"
}

func renew(c *x509.Certificate) string {
	if strings.Contains(issuerName(c), "Let's Encrypt") {
		return "renew it on the server: sudo certbot renew"
	}
	return "renew the certificate on the server"
}
