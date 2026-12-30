package verdict

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
	"github.com/bartlomiejBabij-dev/isitdns/internal/probe"
)

// span writes a duration the way people say it.
func span(d time.Duration) string {
	d = d.Abs()
	day := 24 * time.Hour
	switch {
	case d < time.Millisecond:
		return "under 1 ms"
	case d < time.Second:
		return fmt.Sprintf("%d ms", d.Milliseconds())
	case d < 10*time.Second:
		return fmt.Sprintf("%.1f s", d.Seconds())
	case d < 2*time.Minute:
		return fmt.Sprintf("%d seconds", int(math.Round(d.Seconds())))
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	case d < 2*day:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	case d < 90*day:
		return fmt.Sprintf("%d days", int(d/day))
	case d < 2*365*day:
		return fmt.Sprintf("%d months", int(d/(30*day)))
	}
	return fmt.Sprintf("%d years", int(d/(365*day)))
}

// Brief writes a duration for tables.
func Brief(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return "<1 ms"
	case d < time.Second:
		return fmt.Sprintf("%d ms", d.Milliseconds())
	}
	return fmt.Sprintf("%.1f s", d.Seconds())
}

func in(d time.Duration) string {
	if d < 24*time.Hour {
		return "within a day"
	}
	if d < 48*time.Hour {
		return "tomorrow"
	}
	return "in " + span(d)
}

func date(t time.Time) string { return t.Format("2 January 2006") }

func aheadOrBehind(d time.Duration) string {
	if d > 0 {
		return "ahead"
	}
	return "behind"
}

func doOrDoes(n int) string {
	if n == 1 {
		return "does"
	}
	return "do"
}

func listOf(items []string) string {
	const most = 2
	if len(items) > most {
		return fmt.Sprintf("%s and %d more", strings.Join(items[:most], ", "), len(items)-most)
	}
	return strings.Join(items, " and ")
}

func addrList(addrs []netip.Addr) string {
	names := make([]string, len(addrs))
	for i, ip := range addrs {
		names[i] = ip.String()
	}
	return listOf(names)
}

// said is what a DNS server answered: addresses, or servers for an SRV record.
func said(a dns.Answer) string {
	if n := len(a.Services); n > 1 {
		return fmt.Sprintf("%d servers", n)
	} else if n == 1 {
		return "1 server"
	}
	return addrList(a.Addrs)
}

func dialList(dials []probe.Dial) string {
	names := make([]string, len(dials))
	for i, d := range dials {
		names[i] = d.Addr.Addr().String()
	}
	return listOf(names)
}

// named is "example.com (203.0.113.7)", or just the address if that is all the
// user gave.
func named(f *probe.Facts) string {
	if f.DNS.Literal {
		return f.Target.Display
	}
	return fmt.Sprintf("%s (%s)", f.Target.Display, dialList(f.TCP))
}

func familyName(ip netip.Addr) string {
	if ip.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

func bracketed(ip netip.Addr) string {
	if ip.Is6() {
		return "[" + ip.String() + "]"
	}
	return ip.String()
}

func upperFirst(s string) string { return mapFirst(s, unicode.ToUpper) }
func lowerFirst(s string) string { return mapFirst(s, unicode.ToLower) }

func mapFirst(s string, f func(rune) rune) string {
	r, size := utf8.DecodeRuneInString(s)
	if size == 0 {
		return s
	}
	return string(f(r)) + s[size:]
}
