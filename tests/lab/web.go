package lab

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// Status is a web page that consists of a status code.
func Status(code int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
}

// Site runs an HTTPS server with a valid certificate, and its DNS entry.
func (i *Internet) Site(name, ip string, h http.Handler) {
	i.Name(name, ip)
	i.Web(ip+":443", i.CA.Cert(name), h)
}

// Web runs a web server at addr. Without a certificate it speaks plain HTTP.
func (i *Internet) Web(addr string, cert *tls.Certificate, h http.Handler) {
	var config *tls.Config
	if cert != nil {
		config = &tls.Config{Certificates: []tls.Certificate{*cert}}
	}
	i.WebTLS(addr, config, h)
}

// WebTLS is Web with full control over TLS.
func (i *Internet) WebTLS(addr string, config *tls.Config, h http.Handler) {
	l := i.listen()
	server := &http.Server{
		TLSConfig: config,
		ErrorLog:  log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Date", Now.Format(http.TimeFormat)) // it is always the same time in here
			h.ServeHTTP(w, r)
		}),
	}
	go func() {
		if config != nil {
			server.ServeTLS(l, "", "")
		} else {
			server.Serve(l)
		}
	}()
	i.t.Cleanup(func() { server.Close() })
	i.route("tcp", addr, route{to: l.Addr().String()})
}

// Proxy runs an HTTP proxy at addr and makes the machine under test use it. A
// status other than 200 is all it ever answers.
func (i *Internet) Proxy(addr string, status int) {
	i.UseProxy("http://" + addr)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if _, err := netip.ParseAddr(host); err != nil {
			rec, _, _ := i.Public.find(host)
			if len(rec.Addrs) == 0 {
				return nil, errors.New("no such host")
			}
			host = rec.Addrs[0]
		}
		return i.dial(ctx, network, net.JoinHostPort(host, port))
	}
	forward := &http.Transport{DialContext: dial}
	i.Web(addr, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case status != http.StatusOK:
			w.WriteHeader(status)
		case r.Method == http.MethodConnect:
			up, err := dial(r.Context(), "tcp", r.Host)
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer up.Close()
			down, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer down.Close()
			io.WriteString(down, "HTTP/1.0 200 Connection established\r\n\r\n") // the way tinyproxy says it
			go io.Copy(up, bufio.NewReader(buf))
			io.Copy(down, up)
		default:
			resp, err := forward.RoundTrip(r)
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			w.WriteHeader(resp.StatusCode)
			io.Copy(w, resp.Body)
		}
	}))
}

// UseProxy sets HTTP_PROXY and HTTPS_PROXY of the machine under test.
func (i *Internet) UseProxy(address string) {
	u, err := url.Parse(address)
	if err != nil {
		i.t.Fatal(err)
	}
	i.Prober.ProxyFor = func(*http.Request) (*url.URL, error) { return u, nil }
}

// Authority issues certificates.
type Authority struct {
	net   *Internet
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	above [][]byte // what servers send along with their own certificate
	pool  *x509.CertPool
}

// Authority creates one that nobody trusts, unless it is signed by a parent
// that somebody does.
func (i *Internet) Authority(name pkix.Name, parent *Authority) *Authority {
	a := &Authority{net: i, pool: x509.NewCertPool()}
	template := &x509.Certificate{
		Subject:               name,
		NotBefore:             Now.AddDate(-5, 0, 0),
		NotAfter:              Now.AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	signer := parent
	if parent == nil {
		signer = a
	}
	a.cert, a.key = i.sign(template, signer)
	a.pool.AddCert(a.cert)
	if parent != nil {
		a.above = append([][]byte{a.cert.Raw}, parent.above...)
	}
	return a
}

// publicCA is a root that the machine trusts, with an intermediate below it
// that does the work, as in real life.
func (i *Internet) publicCA() *Authority {
	root := i.Authority(pkix.Name{Organization: []string{"Internet Security Research Group"}, CommonName: "ISRG Root X1"}, nil)
	issuer := i.Authority(pkix.Name{Organization: []string{"Let's Encrypt"}, CommonName: "R11"}, root)
	issuer.pool = root.pool
	return issuer
}

// Cert issues a certificate that is valid for another two months.
func (a *Authority) Cert(names ...string) *tls.Certificate {
	return a.CertWith(nil, names...)
}

// CertWith issues a certificate after change had a go at it.
func (a *Authority) CertWith(change func(*x509.Certificate), names ...string) *tls.Certificate {
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: names[0]},
		NotBefore:   Now.AddDate(0, 0, -30),
		NotAfter:    Now.AddDate(0, 0, 60),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, name)
		}
	}
	if change != nil {
		change(template)
	}
	leaf, key := a.net.sign(template, a)
	return &tls.Certificate{Certificate: append([][]byte{leaf.Raw}, a.above...), PrivateKey: key, Leaf: leaf}
}

// DER is the authority's own certificate, as offered for download.
func (a *Authority) DER() []byte { return a.cert.Raw }

// SelfSigned issues a certificate that vouches for itself.
func (i *Internet) SelfSigned(name string) *tls.Certificate {
	leaf, key := i.sign(&x509.Certificate{
		Subject:   pkix.Name{CommonName: name},
		DNSNames:  []string{name},
		NotBefore: Now.AddDate(0, 0, -30),
		NotAfter:  Now.AddDate(1, 0, 0),
	}, &Authority{})
	return &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
}

// sign fills in the boring parts and signs with the authority's key, or with
// the certificate's own if the authority has none.
func (i *Internet) sign(template *x509.Certificate, by *Authority) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		i.t.Fatal(err)
	}
	template.SerialNumber = big.NewInt(time.Now().UnixNano())
	parent, signer := template, key
	if by.key != nil {
		parent, signer = by.cert, by.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		i.t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		i.t.Fatal(err)
	}
	return cert, key
}
