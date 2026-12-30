package tests

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
	"github.com/bartlomiejBabij-dev/isitdns/tests/lab"
)

func clientOf(net *lab.Internet) *dns.Client {
	return &dns.Client{
		Timeout: time.Second,
		Dial:    net.Prober.Dialer,
		HTTP: &http.Client{Transport: &http.Transport{
			DialContext:       net.Prober.Dialer,
			TLSClientConfig:   &tls.Config{RootCAs: net.Prober.Roots, Time: net.Prober.Now},
			ForceAttemptHTTP2: true,
		}},
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	big := lab.Record{Large: true}
	for n := range 100 {
		big.Addrs = append(big.Addrs, fmt.Sprintf("198.51.100.%d", n))
	}
	for _, c := range []struct {
		about, name, want string
		world             func(*lab.Internet)
	}{
		{"both families", "both.example.com", "ok 203.0.113.9 2001:db8::9",
			func(i *lab.Internet) { i.Name("both.example.com", "2001:db8::9", "203.0.113.9") }},
		{"IPv6 only", "six.example.com", "ok 2001:db8::9",
			func(i *lab.Internet) { i.Name("six.example.com", "2001:db8::9") }},
		{"aliases, in order", "www.example.com", "ok 203.0.113.7 via a.example.net > example.com",
			func(i *lab.Internet) {
				i.Record("www.example.com", lab.Record{Alias: "a.example.net"})
				i.Record("a.example.net", lab.Record{Alias: "example.com"})
			}},
		{"no such name", "nope.example.com", "nxdomain in example.com", nil},
		{"no such ending", "example.con", "nxdomain in .", nil},
		{"no address", "empty.example.com", "no-address in empty.example.com",
			func(i *lab.Internet) {
				i.Register("empty.example.com")
				i.Record("empty.example.com", lab.Record{})
			}},
		{"broken signatures", "bogus.example.com", "servfail because of DNSSEC signature expired",
			func(i *lab.Internet) {
				i.Record("bogus.example.com", lab.Record{Addrs: []string{"203.0.113.9"}, Bogus: true, Reason: 7})
			}},
		{"too large for UDP", "big.example.com", "ok " + strings.Join(big.Addrs, " "),
			func(i *lab.Internet) { i.Record("big.example.com", big) }},
		{"too large for UDP, and TCP is blocked", "big.example.com", "error", func(i *lab.Internet) {
			i.Record("big.example.com", big)
			i.Serve("1.1.1.1:53", says(""))
			i.Silence("1.1.1.1:443")
		}},
		{"port 53 is blocked", "example.com", "ok 203.0.113.7", // DNS over HTTPS to the rescue
			func(i *lab.Internet) { i.Silence("1.1.1.1:53") }},
		{"the server turns us away", "example.com", "refused", func(i *lab.Internet) { i.Public.Refuse() }},
		{"nothing listens", "example.com", "down", func(i *lab.Internet) {
			i.Fail("1.1.1.1:53", syscall.ECONNREFUSED)
			i.Silence("1.1.1.1:443")
		}},
		{"no route", "example.com", "unreachable", (*lab.Internet).Offline},
	} {
		t.Run(c.about, func(t *testing.T) {
			t.Parallel()
			net := lab.New(t)
			if c.world != nil {
				c.world(net)
			}
			if got := describe(clientOf(net).Lookup(context.Background(), net.Prober.Public[0], c.name)); got != c.want {
				t.Errorf("got  %s\nwant %s", got, c.want)
			}
		})
	}
}

func describe(a dns.Answer) string {
	parts := []string{string(a.Status)}
	for _, ip := range a.Addrs {
		parts = append(parts, ip.String())
	}
	if len(a.Aliases) > 0 {
		parts = append(parts, "via "+strings.Join(a.Aliases, " > "))
	}
	if a.Zone != "" && a.Status != dns.OK {
		parts = append(parts, "in "+a.Zone)
	}
	if a.Reason != "" {
		parts = append(parts, "because of "+a.Reason)
	}
	return strings.Join(parts, " ")
}

func TestLookupSRV(t *testing.T) {
	net := lab.New(t)
	net.Record("_mongodb._tcp.db.example.com", lab.Record{Servers: []dns.Service{
		{Host: "second.example.com", Port: 27018, Priority: 20}, {Host: "first.example.com", Port: 27017, Priority: 10}}})
	a := clientOf(net).LookupSRV(context.Background(), net.Prober.Public[0], "_mongodb._tcp.db.example.com")
	want := []dns.Service{{Host: "first.example.com", Port: 27017, Priority: 10}, {Host: "second.example.com", Port: 27018, Priority: 20}}
	if a.Status != dns.OK || !reflect.DeepEqual(a.Services, want) {
		t.Errorf("got %s %v, want %v", a.Status, a.Services, want)
	}
}

func TestLookupUnvalidated(t *testing.T) {
	net := lab.New(t)
	net.Record("bogus.example.com", lab.Record{Addrs: []string{"203.0.113.9"}, Bogus: true})
	if got := describe(clientOf(net).LookupUnvalidated(context.Background(), net.Prober.Public[0], "bogus.example.com")); got != "ok 203.0.113.9" {
		t.Error(got)
	}
}

func TestPackRejectsWhatDNSCannotSay(t *testing.T) {
	for _, name := range []string{"a..b", strings.Repeat("a", 64) + ".com", strings.Repeat("abcdefg.", 40)} {
		if _, err := dns.Pack(1, name, dns.TypeA, false); err == nil {
			t.Errorf("%.80q was accepted", name)
		}
	}
}

// answerFor is a complete response to a question about www.example.com, with
// compressed names, an alias, an address and an extended error.
var answerFor = []byte("\x12\x34\x81\x80\x00\x01\x00\x02\x00\x00\x00\x01" +
	"\x03www\x07example\x03com\x00\x00\x01\x00\x01" +
	"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x02\xc0\x10" +
	"\xc0\x10\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xcb\x00\x71\x07" +
	"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x02\x00\x03")

func TestUnpack(t *testing.T) {
	m, err := dns.Unpack(answerFor)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != 0x1234 || m.Question != "www.example.com" || fmt.Sprint(m.Addrs) != "[203.0.113.7]" ||
		!slices.Equal(m.Aliases, []string{"example.com"}) || m.Reason != "stale answer" {
		t.Errorf("got %+v", m)
	}
	for size := range answerFor { // a message that was cut off anywhere is an error
		if m, err := dns.Unpack(answerFor[:size]); err == nil {
			t.Errorf("the first %d bytes were accepted as %+v", size, m)
		}
	}
}

func TestUnpackHostileNames(t *testing.T) {
	head := "\x00\x00\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00"
	for about, name := range map[string]string{
		"a pointer to itself":     "\xc0\x0c",
		"two pointers in a ring":  "\xc0\x0e\xc0\x0c",
		"a pointer into nowhere":  "\xc3\xff",
		"an unknown label type":   "\x80a",
		"a name without an end":   strings.Repeat("\x3f"+strings.Repeat("a", 63), 5) + "\x00",
		"a label past the end":    "\x3fabc",
		"half a pointer":          "\xc0",
		"nothing where a name is": "",
	} {
		if _, err := dns.Unpack([]byte(head + name)); err == nil {
			t.Errorf("%s was accepted", about)
		}
	}
	m, err := dns.Unpack([]byte(head + "\x05\x1b[31m\x03com\x00\x00\x01\x00\x01"))
	if err != nil || m.Question != "?[31m.com" {
		t.Errorf("control characters must not get through: %q %v", m.Question, err)
	}
}

// FuzzUnpack looks for input that makes the parser panic, hang or let control
// characters through: go test ./tests -fuzz FuzzUnpack
func FuzzUnpack(f *testing.F) {
	f.Add(answerFor)
	if q, err := dns.Pack(7, "example.com", dns.TypeSRV, true); err == nil {
		q[2] |= 0x80 // looks like a response now
		f.Add(q)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := dns.Unpack(b)
		if err != nil {
			return
		}
		names := append([]string{m.Question, m.Zone, m.Reason}, m.Aliases...)
		for _, s := range m.Services {
			names = append(names, s.Host)
		}
		for _, name := range names {
			if strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r > '~' }) {
				t.Errorf("%q has something in it that does not belong on a terminal", name)
			}
		}
	})
}

func TestParseResolvConf(t *testing.T) {
	got := dns.ParseResolvConf("# comment\nsearch example.com\nnameserver 127.0.0.53\nnameserver nonsense\nnameserver\n" +
		"  nameserver\t2001:db8::53\r\nnameserver 127.0.0.53\nnameserver 10.0.0.1\nnameserver 10.0.0.2\n")
	want := []dns.Server{{Addr: "127.0.0.53:53"}, {Addr: "[2001:db8::53]:53"}, {Addr: "10.0.0.1:53"}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
