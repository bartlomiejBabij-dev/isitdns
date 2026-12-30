package probe

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
	"github.com/bartlomiejBabij-dev/isitdns/internal/target"
)

const maxHops = 10

// HTTP is the outcome of a GET request, redirects included.
type HTTP struct {
	Hops       []string // the URLs requested, the last one gave the status
	Status     int
	Took       time.Duration // the server's thinking time for the last request
	Kind       neterr.Kind   // set when no response came
	Err        string
	Loop       bool // redirected in circles
	Server     string
	RetryAfter string
	Location   string // where a redirect that was not followed points
	Challenge  bool   // a bot check stands in the way; browsers get through
	WantsTLS   bool   // plain HTTP was sent to a port that speaks TLS
	WantsCert  bool   // the server insists on a client certificate
	Skew       time.Duration

	next *target.Target
}

// probeHTTP requests the target and follows redirects itself, to see where they
// go wrong.
func (p *Prober) probeHTTP(ctx context.Context, f *Facts) *HTTP {
	h := &HTTP{}
	transport := p.transport(f)
	defer transport.CloseIdleConnections()
	jar, _ := cookiejar.New(nil) // some sites redirect to themselves until a cookie sticks
	client := &http.Client{
		Transport:     transport,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	seen := map[string]int{}
	for url := f.Target.URL(); ; {
		h.Hops = append(h.Hops, url)
		if seen[url]++; len(h.Hops) > maxHops || seen[url] > 2 {
			h.Loop = true
			return h
		}
		resp, start, err := p.get(ctx, client, url, h)
		if err != nil {
			h.Status, h.Kind, h.Err = 0, neterr.Of(err), err.Error()
			if strings.Contains(h.Err, "stream error: ") {
				h.Kind = neterr.Closed // how HTTP/2 hangs up
			}
			// A server that asked for a certificate and did not get one says so, but
			// the message is often lost when it closes the connection.
			h.WantsCert = strings.Contains(h.Err, "tls: certificate required") ||
				len(h.Hops) == 1 && f.TLS != nil && f.TLS.WantsCert && h.Kind != neterr.TimedOut
			if len(h.Hops) > 1 {
				if next, err := target.Parse(url); err == nil {
					h.next = &next
				}
			} else if !f.Target.TLS {
				h.WantsTLS = p.speaksTLS(ctx, f)
			}
			return h
		}
		h.Status = resp.StatusCode
		h.Server = resp.Header.Get("Server")
		h.RetryAfter = resp.Header.Get("Retry-After")
		h.Challenge = resp.Header.Get("Cf-Mitigated") == "challenge"
		h.Skew, _ = p.skew(resp.Header)
		if h.Status == http.StatusBadRequest && !f.Target.TLS && len(h.Hops) == 1 {
			h.WantsTLS = complainsAboutHTTP(start) && p.speaksTLS(ctx, f)
		}

		to, err := resp.Location()
		if err != nil || h.Status/100 != 3 {
			return h
		}
		if f.Self {
			h.Location = to.String()
			return h
		}
		to.Fragment = ""
		url = to.String()
	}
}

// get returns the response and the first bytes of its body, which is closed.
func (p *Prober) get(ctx context.Context, client *http.Client, url string, h *HTTP) (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*p.Timeout)
	defer cancel()
	begin := time.Now()
	var sent atomic.Int64 // nanoseconds after begin; written by the transport's goroutine
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { sent.Store(int64(time.Since(begin))) },
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", p.UserAgent)
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	h.Took = time.Since(begin) - time.Duration(sent.Load())
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	var start []byte
	if resp.StatusCode == http.StatusBadRequest {
		start, _ = io.ReadAll(io.LimitReader(resp.Body, 4096))
	}
	return resp, start, nil
}

// transport connects to the address that was already checked; other hosts are
// looked up the usual way.
func (p *Prober) transport(f *Facts) *http.Transport {
	t := &http.Transport{
		DialContext:       p.dialHost,
		Proxy:             p.proxyFor,
		TLSClientConfig:   &tls.Config{RootCAs: p.Roots, Time: p.Now},
		ForceAttemptHTTP2: true,
	}
	if f != nil && f.Proxy == nil {
		if d := f.Reached(); d != nil {
			t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == f.Target.Addr() {
					addr = d.Addr.String()
				}
				return p.dialHost(ctx, network, addr)
			}
		}
	}
	return t
}

func (p *Prober) speaksTLS(ctx context.Context, f *Facts) bool {
	d := f.Reached()
	if d == nil {
		return false
	}
	connect := func(ctx context.Context) (net.Conn, error) { return p.Dialer(ctx, "tcp", d.Addr.String()) }
	_, _, err := p.handshake(ctx, connect, &tls.Config{ServerName: f.Target.Host, InsecureSkipVerify: true})
	return err == nil
}
