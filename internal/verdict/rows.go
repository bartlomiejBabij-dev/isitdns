package verdict

import (
	"cmp"
	"crypto/tls"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
	"github.com/bartlomiejBabij-dev/isitdns/internal/probe"
)

// Status is how one layer did.
type Status string

// The states of a layer.
const (
	Good    Status = "ok"
	Warn    Status = "warn"
	Bad     Status = "fail"
	Skipped Status = "skipped"
)

// Row summarizes one layer.
type Row struct {
	Layer   string
	Status  Status
	Text    string
	Took    time.Duration
	Details []Detail
	Open    bool // the details explain the trouble, so show them unasked
}

// Detail is a line of fine print below a row.
type Detail struct {
	Cells []string // to be lined up with those of the other lines
	Took  time.Duration
}

func (r *Row) note(format string, args ...any) {
	r.Details = append(r.Details, Detail{Cells: []string{fmt.Sprintf(format, args...)}})
}

func rows(f *probe.Facts, v Verdict, now time.Time) []Row {
	out := []Row{dnsRow(f, v)}
	if f.Proxy != nil {
		out = append(out, proxyRow(f))
	} else {
		out = append(out, tcpRow(f))
	}
	if f.Target.TLS {
		out = append(out, tlsRow(f, now))
	}
	if f.Target.HTTP {
		out = append(out, httpRow(f))
	}
	if f.Next != nil && !v.Works {
		last := &out[len(out)-1]
		last.Status, last.Text = Bad, "redirects to "+f.Next.Target.String()+", which fails"
	}
	if !v.Works && !slices.ContainsFunc(out, func(r Row) bool { return r.Status == Bad }) {
		out[len(out)-1].Status = Bad // every layer did its job, and still it is the wrong server
	}
	for i := range out {
		if v.Works && out[i].Status == Bad {
			out[i].Status = Warn // it did not get in the way
		}
	}
	return out
}

func dnsRow(f *probe.Facts, v Verdict) Row {
	d := f.DNS
	r := Row{Layer: "DNS", Status: Good, Took: d.System.Took}
	for _, answers := range [][]dns.Answer{d.Configured, d.Public} {
		for _, a := range answers {
			if a.Status == dns.Pending {
				continue
			}
			who := a.Server.Name
			if who == "" {
				who = "yours"
			}
			r.Details = append(r.Details, Detail{[]string{a.Server.IP(), who, outcome(a)}, a.Took})
		}
	}
	switch {
	case f.Proxy != nil:
		return Row{Layer: "DNS", Status: Skipped, Text: "left to the proxy"}
	case d.Literal:
		return Row{Layer: "DNS", Status: Skipped, Text: "not needed, this is an address"}
	case deniesCheck(f) && v.Works:
		return Row{Layer: "DNS", Status: Warn, Text: "answers, but blocks " + f.Target.Host, Took: d.System.Took, Details: r.Details}
	case f.Blocked():
		r.Text = "blocked, answered with " + addrList(d.System.Addrs)
	case d.System.Status == dns.OK:
		r.Text = addrList(d.System.Addrs)
		if len(d.Pinned) > 0 && !f.Target.IsLoopback() {
			r.Text += " (from " + d.HostsFile + ")"
		}
		if f.Elsewhere != nil {
			r.Text += ", others say " + f.Elsewhere.Addr.Addr().String()
		}
	default:
		r.Text = outcome(dns.Answer{Status: d.System.Status})
		if len(d.Configured) > 0 && d.System.Status.Silent() {
			r.Text = d.Configured[0].Server.IP() + " " + silence(d.System.Status)
		} else if no := denial(d); no.Status == dns.NoAddress {
			r.Text = outcome(no)
		}
	}
	switch {
	case d.System.Status != dns.OK || v.DNS && !v.Works || v.Code == "hosts-file":
		r.Status, r.Open = Bad, true
	case v.DNS:
		r.Status, r.Open = Warn, true
	}
	return r
}

func outcome(a dns.Answer) string {
	switch a.Status {
	case dns.OK:
		return said(a)
	case dns.NXDomain:
		return "no such name"
	case dns.NoAddress:
		return "no address"
	case dns.ServFail:
		if a.Reason != "" {
			return a.Reason
		}
		return "lookup failed"
	case dns.Refused:
		return "refuses to answer"
	case dns.Down:
		return "not running"
	case dns.Timeout:
		return "no answer"
	case dns.Unreachable:
		return "unreachable"
	}
	return "error"
}

func proxyRow(f *probe.Facts) Row {
	x := f.Proxy
	r := Row{Layer: "PROXY", Status: Good, Text: x.URL + " lets you through", Took: x.Took}
	if x.OK() {
		return r
	}
	r.Status = Bad
	switch {
	case x.Status == http.StatusProxyAuthRequired:
		r.Text = x.URL + " wants a password"
	case !x.Resolved:
		r.Text = x.URL + " does not exist"
	case x.Kind != neterr.None:
		r.Text = x.URL + " " + failure(x.Kind)
	default:
		r.Text = x.URL + " answers " + statusText(x.Status)
	}
	return r
}

func failure(k neterr.Kind) string {
	switch k {
	case neterr.Refused:
		return "refuses the connection"
	case neterr.TimedOut:
		return "does not answer"
	case neterr.NoRoute:
		return "cannot be reached"
	case neterr.Reset, neterr.Closed:
		return "hangs up"
	case neterr.Denied:
		return "is off limits for this machine"
	}
	return "fails"
}

func tcpRow(f *probe.Facts) Row {
	r := Row{Layer: "TCP", Status: Good}
	if len(f.TCP) == 0 {
		return Row{Layer: "TCP", Status: Skipped, Text: "not checked"}
	}
	alive := 0
	for _, d := range f.TCP {
		result := "open"
		if d.OK() {
			alive++
		} else {
			result = failure(d.Kind)
		}
		r.Details = append(r.Details, Detail{[]string{d.Addr.Addr().String(), result}, d.Took})
	}
	port := f.Target.Port
	if up := f.Reached(); up != nil {
		r.Took = up.Took
		r.Text = fmt.Sprintf("port %d is open", port)
		if up.HungUp {
			r.Status, r.Text = Bad, r.Text+", but the server hangs up"
		} else if up.Banner != "" {
			r.Text += ", says “" + up.Banner + "”"
		}
		if v, odd := deadAddresses(f); odd {
			r.Status, r.Open = Warn, true
			r.Text = fmt.Sprintf("port %d is open on %d of %d addresses", port, alive, len(f.TCP))
			if v.Code == "localhost-family" {
				r.Text = fmt.Sprintf("port %d is open on %s only", port, up.Addr.Addr())
			}
		}
		return r
	}
	r.Status, r.Took, r.Open = Bad, slices.MaxFunc(f.TCP, func(a, b probe.Dial) int { return cmp.Compare(a.Took, b.Took) }).Took, len(f.TCP) > 1
	switch f.TCP[0].Kind {
	case neterr.Refused:
		r.Text = fmt.Sprintf("port %d is closed", port)
	case neterr.TimedOut:
		r.Text = fmt.Sprintf("no answer on port %d", port)
	case neterr.NoRoute:
		r.Text = "no route to the server"
	default:
		r.Text = fmt.Sprintf("port %d %s", port, failure(f.TCP[0].Kind))
	}
	return r
}

func tlsRow(f *probe.Facts, now time.Time) Row {
	t := f.TLS
	if t == nil {
		return Row{Layer: "TLS", Status: Skipped, Text: "not checked"}
	}
	r := Row{Layer: "TLS", Status: Good, Took: t.Took}
	for i, c := range t.Chain {
		r.note("%d. %s, issued by %s, valid until %s", i+1, orDash(c.Subject.CommonName), orDash(c.Issuer.CommonName), date(c.NotAfter))
	}
	if len(t.Chain) > 0 && len(t.Chain[0].DNSNames) > 0 {
		r.note("names: %s", strings.Join(t.Chain[0].DNSNames, ", "))
	}
	if t.Problem != "" {
		r.Status = Bad
		r.Text = tlsTrouble(t, now)
		return r
	}
	left := t.Chain[0].NotAfter.Sub(now)
	r.Text = fmt.Sprintf("valid for %s, %s, %s", span(left), tls.VersionName(t.Version), issuerName(t.Chain[0]))
	if t.Missing || left < expiresSoon {
		r.Status = Warn
	}
	return r
}

func tlsTrouble(t *probe.TLS, now time.Time) string {
	switch t.Problem {
	case probe.CertExpired:
		return "certificate expired " + span(now.Sub(t.Bad.NotAfter)) + " ago"
	case probe.CertNotYetValid:
		return "certificate valid from " + date(t.Bad.NotBefore)
	case probe.CertWrongHost:
		return "certificate is for another name"
	case probe.CertSelfSigned:
		return "certificate is self-signed"
	case probe.CertUnknownCA:
		return "certificate from an unknown authority"
	case probe.CertIncomplete:
		return "certificate chain is incomplete"
	case probe.TLSTooOld:
		return "outdated encryption"
	case probe.PlainHTTP:
		return "this port speaks plain HTTP"
	case probe.NotTLS:
		return "this port does not speak TLS"
	case probe.TLSTimeout:
		return "no answer to the handshake"
	case probe.TLSRejected:
		return "handshake refused"
	}
	return "connection cut during the handshake"
}

func httpRow(f *probe.Facts) Row {
	h := f.HTTP
	if h == nil {
		return Row{Layer: "HTTP", Status: Skipped, Text: "not checked"}
	}
	r := Row{Layer: "HTTP", Status: Good, Took: h.Took}
	for i, hop := range h.Hops {
		r.note("%d. %s", i+1, withoutQuery(hop))
	}
	switch {
	case h.Loop:
		r.Status, r.Text = Bad, "redirects in circles"
	case h.WantsTLS:
		r.Status, r.Text = Bad, "this port wants HTTPS"
	case h.WantsCert:
		r.Status, r.Text = Bad, "client certificate required"
	case h.Kind != neterr.None:
		r.Status, r.Text = Bad, map[neterr.Kind]string{neterr.TimedOut: "no response", neterr.Closed: "empty reply",
			neterr.Reset: "connection reset"}[h.Kind]
		if r.Text == "" {
			r.Text = "not a valid response"
		}
	default:
		r.Text = statusText(h.Status)
		if len(h.Hops) > 1 {
			r.Text += " at " + withoutQuery(h.Hops[len(h.Hops)-1])
		}
		switch {
		case h.Status >= 500 || f.Self && h.Status != 204:
			r.Status = Bad
		case h.Status >= 400 || h.Took > slowServer:
			r.Status = Warn
		}
		if f.Self && h.Status == 204 {
			r.Text = "no login page in the way"
		}
	}
	return r
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
