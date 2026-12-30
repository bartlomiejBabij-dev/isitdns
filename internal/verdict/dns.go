package verdict

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
	"github.com/bartlomiejBabij-dev/isitdns/internal/probe"
)

const dnsTooSlow = 800 * time.Millisecond

func dnsFailed(f *probe.Facts) bool {
	return f.DNS.System.Status != dns.OK || f.Blocked()
}

// second returns the first useful second opinion.
func second(answers []dns.Answer) (dns.Answer, bool) {
	for _, a := range answers {
		if a.Status == dns.OK {
			return a, true
		}
	}
	return dns.Answer{}, false
}

// denial returns the most telling negative answer. Those from raw lookups know
// more than the system's bare "not found".
func denial(d probe.DNS) dns.Answer {
	best := dns.Answer{Status: d.System.Status}
	for _, answers := range [][]dns.Answer{d.Public, d.Configured} {
		for _, a := range answers {
			if (a.Status == dns.NXDomain || a.Status == dns.NoAddress) && (best.Zone == "" && len(best.Aliases) == 0) {
				best = a
			}
		}
	}
	return best
}

func judgeDNS(f *probe.Facts) Verdict {
	d, t := f.DNS, f.Target
	other, known := second(d.Public)
	status := d.System.Status
	if t.SRV != "" && !status.Silent() {
		return judgeSRV(f, other, known)
	}

	if f.Blocked() && len(d.Pinned) > 0 {
		return notDNS("hosts-file", "Your hosts file blocks this name.",
			fmt.Sprintf("%s sends %s to %s, an address that leads nowhere.", d.HostsFile, t.Display, addrList(d.System.Addrs)),
			You, fmt.Sprintf("remove the line with %s from %s", t.Display, d.HostsFile))
	}
	if f.Blocked() {
		why := fmt.Sprintf("%s answers %s, an address that leads nowhere. Ad blockers and parental filters do that.", resolverName(d), addrList(d.System.Addrs))
		if known {
			why += fmt.Sprintf(" The real address is %s.", addrList(other.Addrs))
		}
		return isDNS("dns-blocked", "Your DNS server blocks this name.", why, Network,
			"allow "+t.Display+" in your DNS filter, such as Pi-hole", "or "+switchDNS())
	}

	if (status.Silent() || status == dns.ServFail) && f.Net != nil && f.Net.Checked && !f.Net.Online && !known {
		return noInternet(f) // a router without a line behind it cannot look anything up
	}
	if status.Silent() {
		return silentResolver(f, other, known)
	}

	if status == dns.ServFail {
		if d.Unvalidated != nil && d.Unvalidated.Status == dns.OK && !known {
			reason := reasonOf(d)
			if reason == "" {
				reason = "the signatures do not check out"
			}
			return isDNS("dnssec-broken", "The domain's DNSSEC signatures are broken.",
				fmt.Sprintf("DNS servers that check signatures refuse to answer (%s). Without the check the address is %s.", reason, addrList(d.Unvalidated.Addrs)),
				Owner, "the owner has to re-sign the zone or remove its DS record")
		}
		if known {
			return isDNS("resolver-failing", "Yours fails, others work.",
				fmt.Sprintf("%s cannot look up this name. %s has no trouble: %s.", resolverName(d), other.Server.IP(), addrList(other.Addrs)),
				Network, flushDNS(), "or "+switchDNS())
		}
		why := "No DNS server gets a usable answer from them."
		if reason := reasonOf(d); reason != "" {
			why += " The reason given: " + reason + "."
		}
		return isDNS("nameservers-down", "The domain's own name servers are broken.", why,
			Owner, "the owner has to check the name servers: dig +trace NS "+registrable(t.Host))
	}

	if known {
		return isDNS("resolver-outdated", "Yours doesn't know this name, others do.",
			fmt.Sprintf("%s says it does not exist. %s says %s. Your DNS server is either filtering or still remembers a time before the name was created.",
				resolverName(d), other.Server.IP(), addrList(other.Addrs)),
			Network, flushDNS(), "or "+switchDNS())
	}
	return missingName(f)
}

// judgeSRV covers mongodb+srv:// addresses, which are no hostnames but point to
// an SRV record that lists the servers.
func judgeSRV(f *probe.Facts, other dns.Answer, known bool) Verdict {
	record := fmt.Sprintf("_%s._tcp.%s", f.Target.SRV, f.Target.Display)
	if known {
		return isDNS("no-srv-record", "Yours drops SRV records, others don't.",
			fmt.Sprintf("%s has no answer for %s, %s lists %s.", resolverName(f.DNS), record, other.Server.IP(), said(other)), Network,
			switchDNS(), "or use the long form, which needs no SRV record: "+f.Target.SRV+"://host1,…")
	}
	return isDNS("no-srv-record", "The cluster address doesn't exist.",
		fmt.Sprintf("There is no SRV record %s.", record), Name,
		"copy the connection string again from the database provider", "check that the cluster was not deleted or paused")
}

func silentResolver(f *probe.Facts, other dns.Answer, known bool) Verdict {
	d := f.DNS
	why := fmt.Sprintf("%s %s.", resolverName(d), silence(d.System.Status))
	if known {
		why += fmt.Sprintf(" %s does, and says %s.", other.Server.IP(), said(other))
	} else if f.Net != nil && f.Net.Online {
		why += " The internet itself is reachable."
	}
	if len(d.Configured) > 0 && isLoopback(d.Configured[0].Server) {
		return isDNS("resolver-down", "Your DNS server doesn't answer.", why, You, restartResolver(d.Configured[0].Server), "or "+switchDNS())
	}
	return isDNS("resolver-down", "Your DNS server doesn't answer.", why, Network,
		restartNetwork(), "or "+switchDNS())
}

func silence(s dns.Status) string {
	switch s {
	case dns.Down:
		return "is not running"
	case dns.Refused:
		return "refuses to answer you"
	case dns.Unreachable:
		return "cannot be reached"
	}
	return "does not answer"
}

// missingName explains why nobody knows the name.
func missingName(f *probe.Facts) Verdict {
	d, t := f.DNS, f.Target
	no := denial(d)
	name := t.Display

	if t.IsShortName() {
		fix := []string{"in a container: “" + name + "” has to be a service name on the same network"}
		if t.Port != 443 && t.Port != 80 {
			fix = append([]string{fmt.Sprintf("from your own machine: use localhost:%d and publish the port", t.Port)}, fix...)
		} else {
			fix = append([]string{"from your own machine: use localhost and publish the port"}, fix...)
		}
		return isDNS("short-name", fmt.Sprintf("“%s” is not a public name.", name),
			"A single word like this only works inside a Docker Compose or Kubernetes network, or with an entry in the hosts file.",
			You, fix...)
	}
	if t.IsPrivateName() {
		suffix := t.Host[strings.LastIndex(t.Host, "."):]
		if suffix == ".local" {
			return isDNS("private-name", "No device with that name answers.",
				"Names ending in .local are announced by devices on the same network.", Network,
				"check that the device is on and connected to the same Wi-Fi")
		}
		return isDNS("private-name", "This name only exists inside a private network.",
			fmt.Sprintf("Public DNS has no %s names, and %s does not know this one.", suffix, lowerFirst(resolverName(d))), Network,
			"connect to the VPN or the network it belongs to", "or check the spelling")
	}
	if len(no.Aliases) > 0 {
		last := no.Aliases[len(no.Aliases)-1]
		gone := "does not exist"
		if no.Status == dns.NoAddress {
			gone = "has no address"
		}
		return isDNS("dangling-alias", "The name points to something that is gone.",
			fmt.Sprintf("%s is an alias (CNAME) of %s, which %s.", name, last, gone), Owner,
			"the owner has to update or delete the CNAME record")
	}
	if no.Status == dns.NoAddress {
		return isDNS("no-address", "The name exists but has no address.",
			fmt.Sprintf("%s has neither an A nor an AAAA record.", name), Owner,
			"the owner has to add one", "or use the right subdomain, often www."+registrable(t.Host))
	}

	labels := strings.Split(t.Host, ".")
	tld := labels[len(labels)-1]
	domain, spelling := registrable(t.Host), "check the spelling"
	if better := closest(domain, popularDomains); better != "" {
		spelling = "did you mean " + strings.TrimSuffix(t.Host, domain) + better + "?"
	}
	switch {
	case no.Zone == ".":
		fix := []string{"check the spelling"}
		if better := closest(tld, commonTLDs); better != "" {
			fix = []string{"did you mean " + strings.TrimSuffix(name, tld) + better + "?"}
		}
		return isDNS("no-such-tld", fmt.Sprintf("There are no .%s domains.", tld),
			fmt.Sprintf("“.%s” is not an ending that exists.", tld), You, fix...)
	case no.Zone != "" && no.Zone == registrySuffix(t.Host):
		return isDNS("not-registered", "That domain doesn't exist.",
			fmt.Sprintf("Nobody has registered %s, or the registration has lapsed.", domain), Name,
			spelling, "if it is yours: renew it at the registrar")
	case no.Zone != "" && strings.HasSuffix(t.Host, "."+no.Zone):
		return isDNS("no-such-record", "There is no record for that name.",
			fmt.Sprintf("The domain %s exists, but it has no “%s”.", no.Zone, strings.TrimSuffix(t.Host, "."+no.Zone)), Owner,
			"check the spelling",
			"if it is yours, add it, then: isitdns --wait 10m "+name)
	}
	return isDNS("no-such-name", "That name doesn't exist.",
		fmt.Sprintf("%s does not know %s.", resolverName(d), name), Name, spelling, "or connect to the VPN if it is an internal name")
}

func reasonOf(d probe.DNS) string {
	for _, answers := range [][]dns.Answer{d.Public, d.Configured} {
		for _, a := range answers {
			if a.Status == dns.ServFail && a.Reason != "" {
				return a.Reason
			}
		}
	}
	return ""
}

// slowDNS remarks on lookups that work but hold everything up.
func slowDNS(f *probe.Facts) (Verdict, bool) {
	d := f.DNS
	if d.System.Took <= dnsTooSlow || f.Target.IsLoopback() {
		return Verdict{}, false
	}
	why := fmt.Sprintf("Looking up the name took %s.", span(d.System.Took))
	fix := []string{switchDNS()}
	if len(d.Configured) > 1 && d.Configured[0].Status.Silent() {
		dead, alive := d.Configured[0].Server.IP(), d.Configured[1].Server.IP()
		why += fmt.Sprintf(" The first DNS server, %s, is dead, so every program waits for it before trying %s.", dead, alive)
		fix = []string{"remove " + dead + " from the network settings"}
	} else if fast, ok := second(d.Public); ok && fast.Took < d.System.Took/4 {
		why += fmt.Sprintf(" %s needs %s.", fast.Server.IP(), span(fast.Took))
	}
	return isDNS("slow-dns", "It works, but slowly.", why, Network, fix...), true
}

// registrable guesses the part of a hostname that somebody has to register.
func registrable(host string) string {
	suffix := registrySuffix(host)
	labels := strings.Split(strings.TrimSuffix(host, "."+suffix), ".")
	return labels[len(labels)-1] + "." + suffix
}

// registrySuffix returns "com" or "co.uk": the zone in which domains are
// registered. A full public suffix list would weigh more than this program.
func registrySuffix(host string) string {
	labels := strings.Split(host, ".")
	n := len(labels)
	if n >= 3 && len(labels[n-1]) == 2 && secondLevel[labels[n-2]] {
		return strings.Join(labels[n-2:], ".")
	}
	return labels[n-1]
}

var secondLevel = map[string]bool{"ac": true, "co": true, "com": true, "edu": true, "gov": true,
	"go": true, "gob": true, "info": true, "mil": true, "ne": true, "net": true, "nom": true, "or": true, "org": true}

var (
	commonTLDs = []string{"com", "org", "net", "io", "dev", "app", "ai", "co", "me", "info", "edu", "gov",
		"cloud", "online", "tech", "xyz", "eu", "uk", "de", "fr", "es", "it", "nl", "pl", "us", "ca", "au", "in", "jp", "br"}
	popularDomains = []string{"github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "google.com",
		"googleapis.com", "gstatic.com", "youtube.com", "amazonaws.com", "amazon.com", "azure.com", "microsoft.com",
		"windows.net", "cloudflare.com", "npmjs.org", "npmjs.com", "nodejs.org", "pypi.org", "pythonhosted.org",
		"python.org", "docker.com", "docker.io", "stackoverflow.com", "ubuntu.com", "debian.org", "apache.org",
		"mozilla.org", "wikipedia.org", "openai.com", "anthropic.com", "huggingface.co", "vercel.com", "netlify.com",
		"heroku.com", "herokuapp.com", "digitalocean.com", "stripe.com", "slack.com", "facebook.com", "linkedin.com",
		"apple.com", "example.com", "crates.io", "golang.org", "rubygems.org", "kubernetes.io", "mongodb.net"}
)

// closest returns the candidate that is one typo away from word.
func closest(word string, candidates []string) string {
	for _, c := range candidates {
		if oneTypo(word, c) {
			return c
		}
	}
	return ""
}

// oneTypo reports whether a and b differ by one swapped, wrong, missing or
// extra letter.
func oneTypo(a, b string) bool {
	if a == b {
		return false
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	switch len(b) - len(a) {
	case 1:
		return a[i:] == b[i+1:]
	case 0:
		wrong := a[i+1:] == b[i+1:]
		swapped := i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
		return wrong || swapped
	}
	return false
}

func isLoopback(s dns.Server) bool {
	ap, err := netip.ParseAddrPort(s.Addr)
	return err == nil && ap.Addr().IsLoopback()
}

func isPrivate(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || carrierNAT.Contains(ip)
}

// carrierNAT is shared address space, also used by Tailscale.
var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

// resolverName names the DNS server of this machine at the start of a sentence.
func resolverName(d probe.DNS) string {
	switch len(d.Configured) {
	case 0:
		return "Your DNS server"
	case 1:
		return "Your DNS server " + d.Configured[0].Server.IP()
	}
	return "Your first DNS server " + d.Configured[0].Server.IP()
}
