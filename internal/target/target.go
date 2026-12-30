// Package target works out what the user meant: a hostname, a URL, host:port,
// a database connection string, or an error message pasted from another program.
package target

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Target is one thing to check, reduced to what the probes need. It never
// holds credentials: they are dropped while parsing.
type Target struct {
	Host    string // ASCII hostname, or an IP address without brackets
	Display string // the hostname the way the user wrote it (may be Unicode)
	Port    int
	Scheme  string // "https", "postgres", …; empty when only host:port was given
	Path    string // path and query, for HTTP targets
	TLS     bool   // TLS starts right after the TCP handshake
	HTTP    bool   // HTTP is spoken on top
	Guessed bool   // a bare hostname was given, so HTTPS is only an assumption
	SRV     string // service name when the port comes from an SRV record ("mongodb")
}

type service struct {
	port int
	tls  bool
	http bool
}

// schemes maps URL schemes to their default port and to how the server talks.
var schemes = map[string]service{
	"http": {80, false, true}, "https": {443, true, true},
	"ws": {80, false, true}, "wss": {443, true, true},
	"ssh": {22, false, false}, "sftp": {22, false, false}, "git": {9418, false, false},
	"ftp": {21, false, false}, "ftps": {990, true, false},
	"postgres": {5432, false, false}, "postgresql": {5432, false, false},
	"mysql": {3306, false, false}, "mariadb": {3306, false, false},
	"sqlserver": {1433, false, false}, "mssql": {1433, false, false},
	"oracle": {1521, false, false}, "clickhouse": {9000, false, false},
	"mongodb": {27017, false, false}, "memcached": {11211, false, false},
	"redis": {6379, false, false}, "rediss": {6379, true, false},
	"amqp": {5672, false, false}, "amqps": {5671, true, false},
	"nats": {4222, false, false}, "kafka": {9092, false, false},
	"mqtt": {1883, false, false}, "mqtts": {8883, true, false},
	"ldap": {389, false, false}, "ldaps": {636, true, false},
	"smtp": {25, false, false}, "smtps": {465, true, false},
	"imap": {143, false, false}, "imaps": {993, true, false},
	"pop3": {110, false, false}, "pop3s": {995, true, false},
	"dns": {53, false, false}, "rdp": {3389, false, false}, "vnc": {5900, false, false},
}

// tlsPorts and httpPorts tell what to expect behind a bare host:port.
var (
	tlsPorts = map[int]bool{443: true, 465: true, 636: true, 853: true, 990: true, 993: true,
		995: true, 2376: true, 5001: true, 5671: true, 6443: true, 8443: true, 8883: true, 9443: true}
	httpPorts = map[int]bool{80: true, 443: true, 1313: true, 2375: true, 2376: true, 3000: true,
		3001: true, 4000: true, 4200: true, 4321: true, 5000: true, 5001: true, 5173: true, 5174: true,
		5601: true, 6006: true, 6443: true, 7860: true, 8000: true, 8001: true, 8008: true, 8080: true,
		8081: true, 8082: true, 8088: true, 8123: true, 8443: true, 8501: true, 8888: true, 9090: true,
		9200: true, 9443: true, 11434: true, 15672: true}
)

// Parse understands everything people have on their clipboard when something
// does not connect.
func Parse(input string) (Target, error) {
	s := strings.Trim(strings.TrimSpace(input), "\"'`<>")
	if s == "" {
		return Target{}, errors.New("there is nothing to check")
	}
	s = strings.TrimPrefix(s, "jdbc:")
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		return parseURL(strings.ToLower(scheme), rest)
	}

	// git@github.com:org/repo.git and root@server.example
	if at := strings.LastIndex(s, "@"); at >= 0 {
		rest := s[at+1:]
		if host, after, ok := strings.Cut(rest, ":"); ok && !isDigits(after) && !strings.Contains(host, "/") {
			rest = host
		}
		return build("ssh", rest, "")
	}

	authority, path := splitPath(s)
	return build("", authority, path)
}

func parseURL(scheme, rest string) (Target, error) {
	srv := ""
	// postgresql+asyncpg:// names a driver, git+ssh:// names the transport,
	// mongodb+srv:// asks for an SRV lookup.
	if base, extra, ok := strings.Cut(scheme, "+"); ok {
		switch extra {
		case "ssh", "http", "https":
			scheme = extra
		case "srv":
			scheme, srv = base, base
		default:
			scheme = base
		}
	}
	authority, path := splitPath(rest)
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	authority, _, _ = strings.Cut(authority, ";") // jdbc:sqlserver://host:1433;database=x
	authority, _, _ = strings.Cut(authority, ",") // mongodb://a:27017,b:27017
	t, err := build(scheme, authority, path)
	if err != nil {
		return Target{}, err
	}
	if srv != "" {
		t.SRV = srv
		t.TLS = true // SRV connection strings imply TLS
	}
	return t, nil
}

func build(scheme, authority, path string) (Target, error) {
	host, port, err := splitHostPort(authority)
	if err != nil {
		return Target{}, err
	}
	t := Target{Display: strings.TrimSuffix(host, "."), Port: port, Scheme: scheme}
	if t.Host, err = normalizeHost(host); err != nil {
		return Target{}, err
	}

	svc, known := schemes[scheme]
	switch {
	case known:
		t.TLS, t.HTTP = svc.tls, svc.http
		if t.Port == 0 {
			t.Port = svc.port
		}
	case scheme != "" && t.Port == 0:
		return Target{}, fmt.Errorf("I don't know the default port of %s://, please add it: %s://%s:PORT", scheme, scheme, host)
	case t.Port == 0 && t.IsLoopback():
		t.Scheme, t.Port, t.HTTP = "http", 80, true
	case t.Port == 0:
		t.Scheme, t.Port, t.TLS, t.HTTP, t.Guessed = "https", 443, true, true, true
	default:
		t.TLS, t.HTTP = tlsPorts[t.Port], httpPorts[t.Port]
		if t.HTTP {
			t.Scheme = "http"
			if t.TLS {
				t.Scheme = "https"
			}
		}
	}
	if t.HTTP {
		t.Path = path
	}
	return t, nil
}

// splitPath cuts "host:port/path?query#fragment" after the authority and
// drops the fragment.
func splitPath(s string) (authority, path string) {
	i := strings.IndexAny(s, "/?#")
	if i < 0 {
		return s, ""
	}
	path, _, _ = strings.Cut(s[i:], "#")
	if path != "" && path[0] == '?' {
		path = "/" + path
	}
	return s[:i], path
}

func splitHostPort(s string) (host string, port int, err error) {
	host = s
	portText := ""
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			return "", 0, fmt.Errorf("%q is missing a closing bracket", s)
		}
		host, portText = s[1:end], strings.TrimPrefix(s[end+1:], ":")
	case strings.Count(s, ":") == 1:
		host, portText, _ = strings.Cut(s, ":")
	case strings.Count(s, ":") > 1:
		if _, err := netip.ParseAddr(s); err != nil {
			return "", 0, fmt.Errorf("%q is not a hostname, a URL or an address", s)
		}
	}
	if portText != "" {
		port, err = strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("%q is not a port number (1-65535)", portText)
		}
	}
	return host, port, nil
}

// normalizeHost lower-cases, converts to ASCII and validates a hostname.
func normalizeHost(host string) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String(), nil
	}
	ascii, err := toASCII(strings.TrimSuffix(host, "."))
	if err != nil {
		return "", err
	}
	if ascii == "" {
		return "", errors.New("the hostname is missing")
	}
	if len(ascii) > 253 {
		return "", errors.New("the hostname is longer than 253 characters, the DNS limit")
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" {
			return "", fmt.Errorf("%q has an empty part between two dots", host)
		}
		if len(label) > 63 {
			return "", fmt.Errorf("%q is longer than 63 characters, the limit for one part of a hostname", label)
		}
		for _, c := range label {
			if !isHostByte(c) {
				return "", fmt.Errorf("%q is not a hostname: it contains %q", host, c)
			}
		}
	}
	return ascii, nil
}

func isHostByte(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// IP returns the address when the target is a literal IP, not a name.
func (t Target) IP() (netip.Addr, bool) {
	ip, err := netip.ParseAddr(t.Host)
	return ip, err == nil
}

// IsLoopback reports whether the target is this very machine.
func (t Target) IsLoopback() bool {
	if ip, ok := t.IP(); ok {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return t.Host == "localhost" || strings.HasSuffix(t.Host, ".localhost")
}

// privateSuffixes are names that never exist in public DNS.
var privateSuffixes = []string{".internal", ".intranet", ".private", ".corp", ".home", ".lan", ".local",
	".localdomain", ".localhost", ".test", ".home.arpa", ".ts.net"}

// IsPrivateName reports whether the name only makes sense inside some private
// network. Such names are never sent to public DNS servers.
func (t Target) IsPrivateName() bool {
	if _, ok := t.IP(); ok {
		return false
	}
	if t.IsShortName() || t.IsLoopback() {
		return true
	}
	for _, suffix := range privateSuffixes {
		if strings.HasSuffix(t.Host, suffix) {
			return true
		}
	}
	return false
}

// IsShortName reports whether the name is a single word such as "db".
func (t Target) IsShortName() bool {
	_, isIP := t.IP()
	return !isIP && !strings.Contains(t.Host, ".")
}

// Addr is the host:port form used for dialing.
func (t Target) Addr() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// URL is the address of an HTTP target.
func (t Target) URL() string {
	scheme := "http"
	if t.TLS {
		scheme = "https"
	}
	host := t.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if (t.TLS && t.Port != 443) || (!t.TLS && t.Port != 80) {
		host += ":" + strconv.Itoa(t.Port)
	}
	path := t.Path
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path
}

// String is the short label shown to the user. The query string is left out
// because it may carry tokens.
func (t Target) String() string {
	host := t.Display
	if host == "" {
		host = t.Host
	}
	if t.Guessed {
		path, _, _ := strings.Cut(t.Path, "?")
		return host + strings.TrimSuffix(path, "/")
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if t.HTTP {
		label := strings.Replace(t.URL(), "://"+bracket(t.Host), "://"+host, 1)
		label, _, _ = strings.Cut(label, "?")
		return strings.TrimSuffix(label, "/")
	}
	if t.SRV != "" {
		return t.SRV + "+srv://" + host
	}
	return host + ":" + strconv.Itoa(t.Port)
}

func bracket(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}
