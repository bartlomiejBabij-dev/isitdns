package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
)

// Problem names what is wrong with a TLS connection. Empty means nothing is.
type Problem string

// The problems that get their own explanation.
const (
	CertExpired     Problem = "cert-expired"
	CertNotYetValid Problem = "cert-not-yet-valid"
	CertWrongHost   Problem = "cert-wrong-host"
	CertSelfSigned  Problem = "cert-self-signed"
	CertUnknownCA   Problem = "cert-unknown-ca"
	CertIncomplete  Problem = "cert-incomplete-chain"
	TLSTooOld       Problem = "tls-too-old"  // only obsolete versions or ciphers on offer
	TLSFiltered     Problem = "tls-filtered" // cut off only when this hostname is mentioned
	TLSCut          Problem = "tls-cut"
	TLSTimeout      Problem = "tls-timeout"
	TLSRejected     Problem = "tls-rejected"
	PlainHTTP       Problem = "plain-http" // the port speaks HTTP without TLS
	NotTLS          Problem = "not-tls"    // the port speaks something else entirely
)

// TLS describes the handshake and the certificates.
type TLS struct {
	Problem   Problem
	Version   uint16
	Chain     []*x509.Certificate // as sent by the server, its own certificate first
	Bad       *x509.Certificate   // the certificate behind a Cert… problem
	Missing   bool                // the server forgot an intermediate, this machine found it anyway
	WantsCert bool                // the server asked for a client certificate
	ClockOff  time.Duration       // this clock minus real time, measured for date problems only
	Took      time.Duration
	Err       string
}

// ByDate reports whether the problem may be explained by a wrong clock.
func (t *TLS) ByDate() bool { return t.Problem == CertExpired || t.Problem == CertNotYetValid }

// byStranger reports whether the certificate looks like somebody else's, as it
// does when a login page gets in the way.
func (t *TLS) byStranger() bool {
	return t.Problem == CertWrongHost || t.Problem == CertSelfSigned || t.Problem == CertUnknownCA
}

type connector func(ctx context.Context) (net.Conn, error)

func (p *Prober) probeTLS(ctx context.Context, f *Facts) *TLS {
	if f.Proxy != nil {
		proxy, _ := p.proxyOf(f.Target)
		return p.inspectTLS(ctx, f, func(ctx context.Context) (net.Conn, error) {
			conn, status, err := p.throughProxy(ctx, proxy, f.Target.Addr(), true)
			if err == nil && conn == nil {
				err = errors.New("the proxy answered " + http.StatusText(status))
			}
			return conn, err
		})
	}
	return p.tlsVia(ctx, f, f.Reached().Addr)
}

func (p *Prober) tlsVia(ctx context.Context, f *Facts, addr netip.AddrPort) *TLS {
	return p.inspectTLS(ctx, f, func(ctx context.Context) (net.Conn, error) {
		return p.Dialer(ctx, "tcp", addr.String())
	})
}

// inspectTLS completes the handshake without checking anything, so that a bad
// certificate can still be looked at, and does the checks itself afterwards.
func (p *Prober) inspectTLS(ctx context.Context, f *Facts, connect connector) *TLS {
	t := &TLS{}
	host := f.Target.Host
	config := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			t.WantsCert = true
			return &tls.Certificate{}, nil
		},
	}
	state, took, err := p.handshake(ctx, connect, config)
	t.Took = took
	if err != nil {
		t.Err = err.Error()
		p.explainHandshake(ctx, f, connect, t, err)
		return t
	}
	t.Version, t.Chain = state.Version, state.PeerCertificates
	p.judgeChain(ctx, host, t)
	if t.ByDate() {
		t.ClockOff = p.clockOffset(ctx, f, connect)
	}
	return t
}

func (p *Prober) handshake(ctx context.Context, connect connector, config *tls.Config) (tls.ConnectionState, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	raw, err := connect(ctx)
	if err != nil {
		return tls.ConnectionState{}, 0, err
	}
	defer raw.Close()
	start := time.Now()
	conn := tls.Client(raw, config)
	err = conn.HandshakeContext(ctx)
	return conn.ConnectionState(), time.Since(start), err
}

// explainHandshake repeats a failed handshake with one thing changed at a time.
// The variant that works gives the reason away.
func (p *Prober) explainHandshake(ctx context.Context, f *Facts, connect connector, t *TLS, err error) {
	host, kind := f.Target.Host, neterr.Of(err)
	quick, cancel := context.WithTimeout(ctx, min(p.Timeout, 3*time.Second))
	defer cancel()

	plain, legacy, renamed := make(chan bool, 1), make(chan uint16, 1), make(chan bool, 1)
	go func() { plain <- f.Target.HTTP && speaksHTTP(quick, connect, host) }()
	go func() {
		all := slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites())
		ids := make([]uint16, len(all))
		for i, c := range all {
			ids[i] = c.ID
		}
		state, _, err := p.handshake(quick, connect, &tls.Config{ServerName: host, InsecureSkipVerify: true,
			MinVersion: tls.VersionTLS10, CipherSuites: ids})
		if err != nil {
			state.Version = 0
		}
		legacy <- state.Version
	}()
	go func() {
		if kind != neterr.Reset && kind != neterr.Closed && kind != neterr.TimedOut {
			renamed <- false
			return
		}
		_, _, err := p.handshake(quick, connect, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
		renamed <- err == nil || strings.Contains(err.Error(), "remote error: tls")
	}()

	var record tls.RecordHeaderError
	isPlain, version, otherNameWorks := <-plain, <-legacy, <-renamed
	switch {
	case isPlain:
		t.Problem = PlainHTTP
	case errors.As(err, &record):
		t.Problem = NotTLS
	case version != 0 && version < tls.VersionTLS12, version != 0 && kind == neterr.Other:
		t.Problem, t.Version = TLSTooOld, version
	case otherNameWorks:
		t.Problem = TLSFiltered
	case kind == neterr.TimedOut:
		t.Problem = TLSTimeout
	case kind == neterr.Reset || kind == neterr.Closed:
		t.Problem = TLSCut
	default:
		t.Problem = TLSRejected
	}
}

// speaksHTTP reports whether a plain HTTP request gets a proper answer. A TLS
// server that merely complains in plain text does not count.
func speaksHTTP(ctx context.Context, connect connector, host string) bool {
	conn, err := connect(ctx)
	if err != nil {
		return false
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); err != nil {
		return false
	}
	answer, _ := io.ReadAll(io.LimitReader(conn, 4096))
	return bytes.HasPrefix(answer, []byte("HTTP/1.")) && !complainsAboutHTTP(answer)
}

// complainsAboutHTTP recognises how nginx, Apache and Go answer plain HTTP on a
// TLS port.
func complainsAboutHTTP(answer []byte) bool {
	return bytes.Contains(answer, []byte("HTTPS")) || bytes.Contains(answer, []byte("SSL-enabled"))
}

func (p *Prober) judgeChain(ctx context.Context, host string, t *TLS) {
	now, leaf := p.Now(), t.Chain[0]
	chains, err := p.verify(leaf, t.Chain[1:], now)
	t.Bad = leaf
	switch {
	case now.After(leaf.NotAfter):
		t.Problem = CertExpired
	case now.Before(leaf.NotBefore):
		t.Problem = CertNotYetValid
	case leaf.VerifyHostname(host) != nil:
		t.Problem = CertWrongHost
	case err == nil:
		t.Bad = nil
		t.Missing = incomplete(chains, t.Chain)
	case selfSigned(leaf):
		t.Problem = CertSelfSigned
	default:
		for _, c := range t.Chain[1:] {
			if now.After(c.NotAfter) && !selfSigned(c) {
				t.Problem, t.Bad = CertExpired, c
				return
			}
		}
		t.Problem = CertUnknownCA
		if p.findIntermediate(ctx, leaf, now) {
			t.Problem = CertIncomplete
		}
	}
}

func (p *Prober) verify(leaf *x509.Certificate, others []*x509.Certificate, now time.Time) ([][]*x509.Certificate, error) {
	pool := x509.NewCertPool()
	for _, c := range others {
		pool.AddCert(c)
	}
	return leaf.Verify(x509.VerifyOptions{Roots: p.Roots, Intermediates: pool, CurrentTime: now})
}

// incomplete reports whether every way to trust the certificate needs an
// intermediate that the server did not send.
func incomplete(chains [][]*x509.Certificate, sent []*x509.Certificate) bool {
	for _, chain := range chains {
		if len(chain) <= 2 {
			return false // signed by a root directly, or trusted as it is
		}
		if !slices.ContainsFunc(chain[1:len(chain)-1], func(c *x509.Certificate) bool {
			return !slices.ContainsFunc(sent, c.Equal)
		}) {
			return false
		}
	}
	return len(chains) > 0
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) &&
		c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

// findIntermediate downloads the certificates that the server should have sent,
// from the address written in its own certificate. If that makes the chain
// valid, the server's configuration is incomplete.
func (p *Prober) findIntermediate(ctx context.Context, leaf *x509.Certificate, now time.Time) bool {
	if p.Private {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, min(p.Timeout, 4*time.Second))
	defer cancel()
	client := &http.Client{Transport: p.transport(nil)}
	var found []*x509.Certificate
	for current := leaf; len(found) < 3 && len(current.IssuingCertificateURL) > 0; {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, current.IssuingCertificateURL[0], nil)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		if err != nil {
			return false
		}
		if block, _ := pem.Decode(body); block != nil {
			body = block.Bytes
		}
		current, err = x509.ParseCertificate(body)
		if err != nil {
			return false
		}
		found = append(found, current)
		if _, err := p.verify(leaf, found, now); err == nil {
			return true
		}
	}
	return false
}

// clockOffset compares this machine's clock with the target's, and failing
// that with a well-known server over plain HTTP, where dates play no role.
func (p *Prober) clockOffset(ctx context.Context, f *Facts, connect connector) time.Duration {
	ctx, cancel := context.WithTimeout(ctx, min(p.Timeout, 3*time.Second))
	defer cancel()
	urls := []string{}
	if f.Target.HTTP {
		urls = append(urls, f.Target.URL())
	}
	if !p.Private {
		urls = append(urls, SelfCheckURL)
	}
	for _, url := range urls {
		transport := p.transport(nil)
		if url != SelfCheckURL {
			transport.Proxy = nil
			transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return connect(ctx) }
			transport.TLSClientConfig = &tls.Config{ServerName: f.Target.Host, InsecureSkipVerify: true}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", p.UserAgent)
		resp, err := transport.RoundTrip(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if off, ok := p.skew(resp.Header); ok {
			return off
		}
	}
	return 0
}

// skew returns how far this machine's clock is ahead of the server's.
func (p *Prober) skew(h http.Header) (time.Duration, bool) {
	date, err := http.ParseTime(h.Get("Date"))
	if err != nil || h.Get("Age") != "" { // a cached answer carries an old date
		return 0, false
	}
	return p.Now().Sub(date).Truncate(time.Second), true
}
