package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
	"github.com/bartlomiejBabij-dev/isitdns/internal/target"
)

// Proxy is the proxy that the environment asks programs to use.
type Proxy struct {
	URL      string // without credentials
	Var      string // the environment variable it came from
	Local    bool   // it runs on this machine
	Resolved bool   // its hostname has an address
	Kind     neterr.Kind
	Status   int  // its answer to CONNECT, 0 for plain http targets
	Direct   bool // the target can be reached without it
	Took     time.Duration
}

// OK reports whether the proxy let us through.
func (x *Proxy) OK() bool {
	return x.Resolved && x.Kind == neterr.None && (x.Status == 0 || x.Status/100 == 2)
}

// proxyOf returns the proxy in charge of t, or nil, and the setting of one that
// is left out. Only web traffic goes through these proxies.
func (p *Prober) proxyOf(t target.Target) (use *url.URL, ignored string) {
	if !t.HTTP {
		return nil, ""
	}
	req, err := http.NewRequest(http.MethodGet, t.URL(), nil)
	if err != nil {
		return nil, ""
	}
	if use, _ = p.proxyFor(req); use == nil && !p.Direct && p.ProxyFor != nil {
		if u, err := p.ProxyFor(req); err == nil && u != nil {
			ignored = u.Scheme + "://" + u.Host
		}
	}
	return use, ignored
}

// proxyFor returns the HTTP proxy for a request. SOCKS is not supported, so it
// is ignored everywhere rather than here and there.
func (p *Prober) proxyFor(req *http.Request) (*url.URL, error) {
	if p.Direct || p.ProxyFor == nil {
		return nil, nil
	}
	u, err := p.ProxyFor(req)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, err
	}
	return u, nil
}

func proxyVar(t target.Target) string {
	names := []string{"HTTP_PROXY", "http_proxy"}
	if t.TLS {
		names = []string{"HTTPS_PROXY", "https_proxy"}
	}
	for _, name := range names {
		if os.Getenv(name) != "" {
			return name
		}
	}
	return names[0]
}

func proxyAddr(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "https" {
		return net.JoinHostPort(u.Hostname(), "443")
	}
	return net.JoinHostPort(u.Hostname(), "80")
}

func (p *Prober) probeProxy(ctx context.Context, u *url.URL, t target.Target) *Proxy {
	x := &Proxy{URL: u.Scheme + "://" + u.Host, Var: proxyVar(t), Resolved: true}
	if own, err := target.Parse(u.Host); err == nil {
		x.Local = own.IsLoopback()
		if _, isIP := own.IP(); !isIP {
			lookup, cancel := context.WithTimeout(ctx, p.Timeout)
			addrs, err := p.System(lookup, own.Host)
			cancel()
			x.Resolved = err == nil && len(addrs) > 0
		}
	}
	if x.Resolved {
		start := time.Now()
		conn, status, err := p.throughProxy(ctx, u, t.Addr(), t.TLS)
		x.Took, x.Status, x.Kind = time.Since(start), status, neterr.Of(err)
		if conn != nil {
			conn.Close()
		}
	}
	if !x.OK() {
		p.step("trying without the proxy")
		direct, cancel := context.WithTimeout(ctx, p.Timeout)
		defer cancel()
		if conn, err := p.dialHost(direct, "tcp", t.Addr()); err == nil {
			conn.Close()
			x.Direct = true
		}
	}
	return x
}

// throughProxy connects to the proxy and, if tunnel is set, asks it for a
// connection to addr. A refusal is reported as a status, not as an error.
func (p *Prober) throughProxy(ctx context.Context, u *url.URL, addr string, tunnel bool) (net.Conn, int, error) {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	conn, err := p.dialHost(ctx, "tcp", proxyAddr(u))
	if err != nil {
		return nil, 0, err
	}
	raw := conn
	defer context.AfterFunc(ctx, func() { raw.SetDeadline(time.Now()) })()
	if u.Scheme == "https" {
		conn = tls.Client(raw, &tls.Config{ServerName: u.Hostname(), RootCAs: p.Roots, Time: p.Now})
	}
	if !tunnel {
		return conn, 0, nil
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: http.Header{"User-Agent": {p.UserAgent}},
	}
	if u.User != nil {
		password, _ := u.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + password))
		req.Header.Set("Proxy-Authorization", "Basic "+token)
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, 0, err
	}
	// The proxy says nothing after its answer until we speak, so the buffered
	// reader cannot swallow bytes that belong to the tunnel. The body stays open
	// on purpose: closing it would mean waiting for the end of the tunnel.
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		conn.Close()
		return nil, 0, err
	}
	if resp.StatusCode/100 != 2 {
		conn.Close()
		return nil, resp.StatusCode, nil
	}
	return conn, resp.StatusCode, nil
}
