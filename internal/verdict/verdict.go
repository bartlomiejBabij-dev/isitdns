// Package verdict turns the facts collected by package probe into an answer:
// is it DNS, and if not, what is it, whose problem is it, and what helps.
//
// Nothing in here touches the network, so every rule can be tested with a
// handful of made-up facts.
package verdict

import (
	"fmt"
	"strings"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
	"github.com/bartlomiejBabij-dev/isitdns/internal/probe"
)

// Who has to act. The wording is shown to the user as it is.
const (
	You     = "you: this can be fixed on this machine"
	Network = "your network, not the server"
	Server  = "the server's side, not you"
	Owner   = "the domain's owner, not you"
	Name    = "you, if it is a typo; otherwise its owner"
)

// Verdict is the answer.
type Verdict struct {
	Target   string
	Code     string // stable identifier, for scripts
	DNS      bool   // the question this whole program exists for
	Works    bool   // the target works, though there may be remarks
	Headline string
	Why      string
	Who      string
	Fix      []string
	Notes    []string // other findings that do not stop anything
	Rows     []Row
}

// Judge decides. It walks up the layers and stops at the first broken one.
func Judge(f *probe.Facts, now time.Time) Verdict {
	v := judge(f, now)
	v.Target = f.Target.String()
	switch {
	case f.Self:
		v.Target = "your internet connection"
	case f.Cluster != nil:
		v.Target = f.Cluster.String()
	}
	v.Rows = rows(f, v, now)
	return v
}

func judge(f *probe.Facts, now time.Time) Verdict {
	switch {
	case f.Proxy != nil && !f.Proxy.OK():
		return judgeProxy(f)
	case f.Proxy != nil && f.HTTP != nil && f.HTTP.Status == 407:
		return proxyVerdict(f, 407) // plain http:// is not tunneled, so the refusal comes as an answer
	case f.Proxy == nil && f.Net != nil && !f.Net.LocalIP.IsValid() && !f.Target.IsLoopback() && f.Reached() == nil:
		return notDNS("offline", "You're offline.",
			"This machine has no route to the internet.", You,
			"check Wi-Fi, the cable or the VPN")
	case f.Self:
		return judgeSelf(f, now)
	case f.Proxy == nil && dnsFailed(f):
		return judgeDNS(f)
	case f.Net != nil && f.Net.Portal:
		return loginPage()
	case f.Proxy == nil && f.Reached() == nil:
		return judgeTCP(f)
	case f.Reached() != nil && f.Reached().HungUp:
		return hangsUp(f)
	case f.TLS != nil && f.TLS.Problem != "":
		return judgeTLS(f, now)
	case f.Next != nil:
		next := judge(f.Next, now)
		if next.Works {
			break // it failed a moment ago and works now
		}
		next.Why = fmt.Sprintf("%s redirects to %s, and that is where it breaks. %s", f.Target, f.Next.Target, next.Why)
		return next
	}
	if f.HTTP != nil {
		if v, broken := judgeHTTP(f, now); broken {
			return v
		}
	}
	return works(f, now)
}

func isDNS(code, detail, why, who string, fix ...string) Verdict {
	return Verdict{Code: code, DNS: true, Headline: strings.TrimSpace("It's DNS. " + detail), Why: why, Who: who, Fix: fix}
}

func notDNS(code, culprit, why, who string, fix ...string) Verdict {
	return Verdict{Code: code, Headline: "It's not DNS. " + culprit, Why: why, Who: who, Fix: fix}
}

// works builds the verdict for a target that can be used. Everything odd that
// turned up on the way is a remark; the most important one gets the headline.
func works(f *probe.Facts, now time.Time) Verdict {
	remarks := remarksOn(f, now)
	v := notDNS("ok", f.Target.String()+" works from here.", "", "")
	if f.Self {
		v.Headline = "It's not DNS. Your internet connection works."
	}
	if status := answer(f, now); status != nil {
		v = *status
	} else if len(remarks) > 0 && remarks[0].Headline != "" {
		v, remarks = remarks[0], remarks[1:]
	}
	v.Works = true
	for _, r := range remarks {
		v.Notes = append(v.Notes, r.Why)
	}
	return v
}

// remarksOn lists what is odd about a working connection, most important
// first. A remark without a headline is only ever a footnote.
func remarksOn(f *probe.Facts, now time.Time) []Verdict {
	var out []Verdict
	add := func(v Verdict) { out = append(out, v) }

	if f.Proxy == nil {
		if v, ok := slowDNS(f); ok {
			add(v)
		}
		if v, ok := deadAddresses(f); ok {
			add(v)
		}
		if f.NoHTTPS {
			add(notDNS("no-https", "It works, but only over plain http://.",
				fmt.Sprintf("Nothing answers on port 443 of %s, only on port 80.", f.Target.Display), Server,
				"use http://"+f.Target.Display, "or enable HTTPS on the server"))
		}
		if len(f.DNS.Pinned) > 0 && !f.Target.IsLoopback() {
			add(Verdict{Why: fmt.Sprintf("The address comes from %s, not from DNS.", f.DNS.HostsFile)})
		}
	}
	if h := f.HTTP; h != nil {
		if h.Took > slowServer {
			add(notDNS("slow-server", "It works, but the server is slow.",
				fmt.Sprintf("It took %s to start answering.", span(h.Took)), Server,
				"look at the application's logs and load"))
		}
		if off := h.Skew.Abs(); off > clockTolerance {
			add(notDNS("clock-skew", "It works, but your clock is wrong.",
				fmt.Sprintf("This machine is %s %s. Logins, tokens and one-time codes may fail.", span(off), aheadOrBehind(h.Skew)),
				You, syncClock()))
		}
	}
	if t := f.TLS; t != nil && len(t.Chain) > 0 {
		if vendor := interceptor(t.Chain); vendor != "" {
			add(Verdict{Why: upperFirst(vendor) + " inspects your TLS traffic. Programs with their own list of authorities (Node, Python, Java) may reject its certificates."})
		}
		if t.Missing {
			add(notDNS("cert-incomplete-chain", "It works here, but not everywhere.",
				"The server does not send its intermediate certificate. This machine found it anyway; curl, Python and Node often do not.",
				Server, "configure the full chain on the server (fullchain.pem, not cert.pem)"))
		}
		if left := t.Chain[0].NotAfter.Sub(now); left < expiresSoon {
			add(notDNS("cert-expiring", "It works, but not for long.",
				fmt.Sprintf("The certificate expires %s.", in(left)), Server, renew(t.Chain[0])))
		}
	}
	if f.Ignored != "" {
		add(Verdict{Why: fmt.Sprintf("Your proxy setting %s was left out of this check, which supports HTTP proxies only.", f.Ignored)})
	}
	if x := f.Proxy; x != nil {
		add(Verdict{Why: fmt.Sprintf("Checked through your proxy %s (%s). Use --direct to go around it.", x.URL, x.Var)})
	}
	return out
}

const (
	slowServer     = 3 * time.Second
	clockTolerance = 2 * time.Minute
	expiresSoon    = 14 * 24 * time.Hour
)

// deadAddresses covers names with several addresses of which only some work.
func deadAddresses(f *probe.Facts) (Verdict, bool) {
	var dead4, dead6, alive4, alive6 []probe.Dial
	for _, d := range f.TCP {
		v6 := d.Addr.Addr().Is6()
		switch {
		case d.OK() && v6:
			alive6 = append(alive6, d)
		case d.OK():
			alive4 = append(alive4, d)
		case d.Kind == neterr.NoRoute:
			// This machine has no IPv6, which is common and harmless.
		case v6:
			dead6 = append(dead6, d)
		default:
			dead4 = append(dead4, d)
		}
	}
	dead, total := len(dead4)+len(dead6), len(f.TCP)
	switch {
	case dead == 0, f.Reached() == nil:
		return Verdict{}, false
	case f.Target.IsLoopback():
		up, down := f.Reached().Addr.Addr(), append(dead4, dead6...)[0].Addr.Addr()
		return notDNS("localhost-family", fmt.Sprintf("It works on %s, but not on %s.", up, down),
			fmt.Sprintf("“localhost” means both. Programs that try %s first get “connection refused”.", familyName(down)), You,
			fmt.Sprintf("use %s instead of localhost", bracketed(up)), "or make the server listen on both addresses"), true
	case len(dead6) > 0 && len(dead4) == 0 && len(alive6) == 0:
		return notDNS("ipv6-broken", "It works, but IPv6 is broken.",
			"Your network offers IPv6, but nothing gets through. Programs stall before they fall back to IPv4.", Network,
			"restart the router, or turn IPv6 off for this connection"), true
	}
	return notDNS("flaky", "It works, but only some of the time.",
		fmt.Sprintf("%d of %d addresses %s not work (%s), so some connections hang or fail.",
			dead, total, doOrDoes(dead), dialList(append(dead4, dead6...))), Server,
		"take the dead address out of DNS, or repair the machine behind it"), true
}
