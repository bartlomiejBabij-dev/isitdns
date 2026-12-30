package dns

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
)

// Status sums up what one resolver said about a name.
type Status string

// The possible outcomes. The zero value means the answer did not arrive before
// somebody stopped waiting for it.
const (
	Pending     Status = ""
	OK          Status = "ok"
	NXDomain    Status = "nxdomain"   // the name does not exist
	NoAddress   Status = "no-address" // it exists, but has neither A nor AAAA records
	ServFail    Status = "servfail"   // the resolver could not find out
	Refused     Status = "refused"    // the resolver does not talk to us
	Down        Status = "down"       // nothing is listening at the resolver's address
	Timeout     Status = "timeout"
	Unreachable Status = "unreachable"
	Failed      Status = "error"
)

// Silent reports whether the resolver itself was the problem.
func (s Status) Silent() bool {
	return s == Timeout || s == Unreachable || s == Refused || s == Down || s == Failed
}

// Server is a resolver that can be asked directly.
type Server struct {
	Name string // "Cloudflare", or empty for the ones configured on this machine
	Addr string // host:port
	DoH  string // DNS-over-HTTPS address, used when port 53 is blocked
}

// IP is the address without the port, for display.
func (s Server) IP() string {
	host, port, err := net.SplitHostPort(s.Addr)
	if err != nil || port != "53" {
		return s.Addr
	}
	return host
}

// Public lists well-known resolvers used as a second opinion. All of them
// validate DNSSEC and are reachable by address, without DNS.
var Public = []Server{
	{Name: "Cloudflare", Addr: "1.1.1.1:53", DoH: "https://1.1.1.1/dns-query"},
	{Name: "Google", Addr: "8.8.8.8:53", DoH: "https://8.8.8.8/dns-query"},
	{Name: "Quad9", Addr: "9.9.9.9:53", DoH: "https://9.9.9.9/dns-query"},
}

// Answer is what one resolver said about one name.
type Answer struct {
	Server   Server
	Status   Status
	Addrs    []netip.Addr
	Services []Service // answers to LookupSRV
	Aliases  []string
	Zone     string // on NXDomain and NoAddress: the zone that denied the name
	Reason   string
	Took     time.Duration
}

// Client asks one resolver at a time. The zero value is ready to use.
type Client struct {
	Timeout time.Duration // per attempt, 1.5 s by default
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	HTTP    *http.Client // for DNS over HTTPS
}

// Lookup asks server for the IPv4 and IPv6 addresses of name.
func (c *Client) Lookup(ctx context.Context, server Server, name string) Answer {
	return c.lookup(ctx, server, name, false)
}

// LookupUnvalidated is Lookup with DNSSEC checks turned off at the resolver.
func (c *Client) LookupUnvalidated(ctx context.Context, server Server, name string) Answer {
	return c.lookup(ctx, server, name, true)
}

// LookupSRV asks server for the SRV records of name.
func (c *Client) LookupSRV(ctx context.Context, server Server, name string) Answer {
	start := time.Now()
	m, err := c.query(ctx, server, name, TypeSRV, false)
	slices.SortStableFunc(m.Services, func(a, b Service) int { return cmp.Compare(a.Priority, b.Priority) })
	return Answer{Server: server, Status: statusOf(m, err), Services: m.Services, Aliases: m.Aliases,
		Zone: m.Zone, Reason: m.Reason, Took: time.Since(start)}
}

func (c *Client) lookup(ctx context.Context, server Server, name string, noValidate bool) Answer {
	start := time.Now()
	var (
		wg   sync.WaitGroup
		msgs [2]Message
		errs [2]error
	)
	for i, qtype := range []uint16{TypeA, TypeAAAA} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			msgs[i], errs[i] = c.query(ctx, server, name, qtype, noValidate)
		}()
	}
	wg.Wait()
	a := merge(msgs, errs)
	a.Server, a.Took = server, time.Since(start)
	return a
}

// merge combines the A and AAAA answers. An address in either wins; otherwise
// the more definite of the two answers does.
func merge(msgs [2]Message, errs [2]error) Answer {
	var a Answer
	rank := map[Status]int{NXDomain: 8, NoAddress: 7, ServFail: 6, Refused: 5, Down: 4, Timeout: 3, Unreachable: 2, Failed: 1}
	for i := range msgs {
		m, status := msgs[i], statusOf(msgs[i], errs[i])
		if status == OK {
			a.Addrs = append(a.Addrs, m.Addrs...)
		}
		if a.Status == Pending || a.Status != OK && (status == OK || rank[status] > rank[a.Status]) {
			a.Status, a.Zone, a.Reason = status, m.Zone, m.Reason
		}
		if len(m.Aliases) > len(a.Aliases) {
			a.Aliases = m.Aliases
		}
	}
	return a
}

func statusOf(m Message, err error) Status {
	switch neterr.Of(err) {
	case neterr.None:
	case neterr.NoRoute:
		return Unreachable
	case neterr.TimedOut:
		return Timeout
	case neterr.Refused:
		return Down
	default:
		return Failed
	}
	switch {
	case m.RCode == RCodeNXDomain:
		return NXDomain
	case m.RCode == RCodeServFail:
		return ServFail
	case m.RCode == RCodeRefused:
		return Refused
	case m.RCode != RCodeOK:
		return Failed
	case len(m.Addrs)+len(m.Services) == 0:
		return NoAddress
	}
	return OK
}

// query asks over UDP. If that fails, the packet got lost or port 53 is
// blocked, so it tries again and asks over HTTPS at the same time.
func (c *Client) query(ctx context.Context, server Server, name string, qtype uint16, noValidate bool) (Message, error) {
	m, err := c.overUDP(ctx, server, name, qtype, noValidate)
	if err == nil || ctx.Err() != nil {
		return m, err
	}
	type result struct {
		m   Message
		err error
	}
	results, tries := make(chan result, 2), 0
	if neterr.Of(err) == neterr.TimedOut {
		tries++
		go func() {
			m, err := c.overUDP(ctx, server, name, qtype, noValidate)
			results <- result{m, err}
		}()
	}
	if server.DoH != "" {
		tries++
		go func() {
			m, err := c.overHTTPS(ctx, server.DoH, name, qtype, noValidate)
			results <- result{m, err}
		}()
	}
	for ; tries > 0; tries-- {
		if r := <-results; r.err == nil {
			return r.m, nil
		}
	}
	return Message{}, err
}

// overUDP sends one packet. Answers that do not fit are fetched over TCP.
func (c *Client) overUDP(ctx context.Context, server Server, name string, qtype uint16, noValidate bool) (Message, error) {
	id := uint16(rand.Uint32())
	q, err := Pack(id, name, qtype, noValidate)
	if err != nil {
		return Message{}, err
	}
	m, err := c.exchange(ctx, "udp", server.Addr, q, id)
	if err == nil && m.Truncated {
		full, err := c.exchange(ctx, "tcp", server.Addr, q, id)
		if err == nil {
			return full, nil
		}
		if len(m.Addrs)+len(m.Services) == 0 { // or else the first few addresses will do
			return Message{}, fmt.Errorf("the answer needs TCP, which does not work: %v", err)
		}
	}
	return m, err
}

func (c *Client) exchange(ctx context.Context, network, addr string, q []byte, id uint16) (Message, error) {
	ctx, cancel := context.WithTimeout(ctx, c.patience())
	defer cancel()
	dial := c.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, network, addr)
	if err != nil {
		return Message{}, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return Message{}, err
	}

	if network == "tcp" {
		q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	}
	if _, err := conn.Write(q); err != nil {
		return Message{}, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := readAnswer(conn, network, buf)
		if err != nil {
			return Message{}, err
		}
		m, err := Unpack(buf[:n])
		if network == "udp" && (err != nil || m.ID != id) {
			continue // a stray or spoofed packet, keep waiting for the real one
		}
		return m, err
	}
}

func (c *Client) patience() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 1500 * time.Millisecond
}

func readAnswer(conn net.Conn, network string, buf []byte) (int, error) {
	if network == "udp" {
		return conn.Read(buf)
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return 0, err
	}
	return io.ReadFull(conn, buf[:binary.BigEndian.Uint16(size[:])])
}

func (c *Client) overHTTPS(ctx context.Context, url, name string, qtype uint16, noValidate bool) (Message, error) {
	q, err := Pack(0, name, qtype, noValidate) // RFC 8484 wants ID 0, so that caches work
	if err != nil {
		return Message{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*c.patience()) // more round trips than UDP
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(q))
	if err != nil {
		return Message{}, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return Message{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Message{}, fmt.Errorf("%s answered %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return Message{}, err
	}
	return Unpack(body)
}

// ParseResolvConf returns the resolvers listed in an /etc/resolv.conf file.
func ParseResolvConf(text string) []Server {
	var out []Server
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		ip, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		s := Server{Addr: net.JoinHostPort(ip.String(), "53")}
		if !slices.Contains(out, s) && len(out) < 3 { // the C library reads three as well
			out = append(out, s)
		}
	}
	return out
}
