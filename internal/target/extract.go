package target

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// Building blocks for the patterns below. RE2 guarantees linear time, so it is
// safe to run them on megabytes of build output.
var blocks = strings.NewReplacer(
	"<host>", `(?P<host>\[[0-9A-Fa-f:.%]+\]|[\pL\pN_][\pL\pN_.\-]*)`,
	"<fqdn>", `(?P<host>[\pL\pN_][\pL\pN_\-]*(?:\.[\pL\pN_][\pL\pN_\-]*)+)`,
	"<v6>", `(?P<host>[0-9A-Fa-f]*:[0-9A-Fa-f:]*:[0-9A-Fa-f]*)`,
	"<port>", `(?P<port>\d{1,5})`,
	"<url>", "(?P<url>[A-Za-z][A-Za-z0-9+.\\-]*://[^\\s'\"<>`)\\],]+)",
	"<q>", "[\"'‘’“”`]",
)

// patterns recognise the network errors of common programs. The comment names
// the programs; tests/extract_test.go holds a real message for each.
var patterns = compile(
	// curl, git, ssh, PHP, cargo: Could not resolve host: api.example.com
	`could ?(?:not|n't) resolve (?:host(?: ?name)?|proxy(?: name)?):? <q>?<host>`,
	// apt: Could not resolve 'archive.ubuntu.com' / Temporary failure resolving '…'
	`(?:could not resolve|failure resolving) <q><host>`,
	// PowerShell, .NET Framework
	`remote name could not be resolved: <q><host>`,
	// Node: getaddrinfo ENOTFOUND api.example.com / querySrv ENOTFOUND _mongodb._tcp.…
	`(?-i:(?:getaddrinfo|query[A-Z][A-Za-z]*) E[A-Z_]{4,}) <host>`,
	// PHP: getaddrinfo for db failed
	`getaddrinfo for <host> failed`,
	// PyMongo: The DNS query name does not exist: _mongodb._tcp.cluster0.example.net.
	`DNS query name does not exist: <host>`,
	// Node: connect ECONNREFUSED ::1:3000
	`(?-i:connect E[A-Z]{4,}) <v6>:<port>\b`,
	// Node: connect ECONNREFUSED 127.0.0.1:5432
	`(?-i:connect E[A-Z]{4,}) <host>:<port>`,
	// Node (undici): Connect Timeout Error (attempted address: api.example.com:443, …)
	`attempted address(?:es)?: <host>:<port>`,
	// Node: Hostname/IP does not match certificate's altnames: Host: api.example.com. is not in …
	`altnames: Host: <host>`,
	// Prisma: Can't reach database server at `localhost:5432`
	`can(?:'t|not) reach database server at <q><host><q>?:<q>?<port>`,
	// Python requests, urllib3, pip: HTTPSConnectionPool(host='pypi.org', port=443)
	`(?P<scheme>https?)Connection(?:Pool)?\(host='<host>', port=<port>\)`,
	// Python urllib3 2, psycopg 3
	`failed to resolve(?: host)? <q><host>`,
	// Python redis: Error 111 connecting to localhost:6379. / gh: error connecting to api.github.com
	`error(?: -?\d+)? connecting to <host>(?::<port>)?`,
	// Python aiohttp: Cannot connect to host api.example.com:443
	`connect to host <host>:<port>`,
	// Python asyncio: Connect call failed ('127.0.0.1', 5432)
	`connect call failed \('<host>', <port>`,
	// Go, Docker, kubectl, Terraform: lookup api.example.com on 127.0.0.53:53: no such host
	`\blookup <host>(?: on \S+)?: (?:no such host|no answer|server misbehaving|temporary failure|[^\n]*(?:i/o timeout|refused|unreachable|no route))`,
	// Go: dial tcp [::1]:5432: / dial tcp 10.0.0.5:5432: / dial tcp db.example.com:5432:
	`dial (?:tcp|udp)[46]? <host>:<port>`,
	// Go: Get "https://api.example.com/v1": x509: certificate has expired
	`\b(?:get|head|post|put|patch|delete) "<url>"`,
	// Docker: Cannot connect to the Docker daemon at tcp://localhost:2375
	`docker (?:daemon|API) at <url>`,
	// git: fatal: unable to access 'https://github.com/a/b.git/'
	`unable to access <q><url>`,
	// npm, node-fetch: request to https://registry.npmjs.org/x failed
	`request to <url> failed`,
	// Rust (reqwest): error sending request for url (https://api.example.com/)
	`for url \(<url>\)`,
	// Guzzle, Laravel: cURL error 60: … for https://api.example.com/
	`curl error \d+: .* for <url>`,
	// AWS CLI, boto3: Could not connect to the endpoint URL: "https://…"
	`endpoint URL: "<url>"`,
	// Celery: Cannot connect to amqp://guest:**@127.0.0.1:5672//
	`cannot connect to <url>`,
	// Maven: Could not transfer artifact … from/to central (https://repo.maven.apache.org/maven2)
	`from/to \S+ \(<url>\)`,
	// Gradle: Could not GET 'https://plugins.gradle.org/m2/…'
	`could not (?:get|head) <q><url>`,
	// nginx: connect() failed (111: Connection refused) … upstream: "http://127.0.0.1:3000/"
	`upstream: "<url>"`,
	// nginx: host not found in upstream "app"
	`host not found in upstream "<host>(?::<port>)?"`,
	// curl, ssh, nc: connect to host example.com port 22: Connection refused
	`connect(?:ion)? to (?:host )?<host>,? port <port>`,
	`connect(?:ion)? to (?:host )?<v6>,? port <port>`,
	// nc: connect to localhost (127.0.0.1) port 5432 (tcp) failed
	`connect to <host> \([^)]*\) port <port>`,
	// ssh: Connection closed by 203.0.113.7 port 22
	`connection (?:closed|reset) by <host> port <port>`,
	// curl with LibreSSL or OpenSSL: SSL_connect: SSL_ERROR_SYSCALL in connection to github.com:443
	`in connection to <host>:<port>`,
	// psql, libpq
	`could not translate host name <q><host>`,
	`connection to server at <q><host><q>(?: \([^)]*\))?, port <port>`,
	`server running on host <q><host><q>[^\n]*(?:\n[^\n]*)?on port <port>`,
	// MySQL, MariaDB
	`connect to (?:MySQL|MariaDB) server on <q>?<host>(?::<port>)?`,
	`unknown (?:MySQL|MariaDB) server host <q>?<host>`,
	// redis-cli
	`could not connect to redis at <host>:<port>`,
	// MongoDB drivers
	`failed to connect to server \[<host>:<port>\]`,
	`ServerSelectionTimeoutError: <host>:<port>`,
	// Java
	`UnknownHostException: (?:Failed to resolve )?<q>?<host>`,
	`connect to <host>:<port> \[`,
	`connection to <host>:<port> refused`,
	`connection (?:refused|timed out)[^:]*: (?:no further information: )?<host>/[0-9A-Fa-f:.]+:<port>`,
	// Kafka: Connection to node -1 (localhost/127.0.0.1:9092) could not be established
	`\(<host>/[0-9A-Fa-f:.]+:<port>\) could not be established`,
	// OkHttp, Npgsql: Failed to connect to localhost/127.0.0.1:8080
	`failed to connect to /?<host>(?:/[0-9A-Fa-f:.]+)?:<port>`,
	// Ruby
	`TCP connection to <host>:<port>`,
	// .NET: No such host is known. (api.example.com:443)
	`(?:host is known|servname provided, or not known|name or service not known|connection refused|actively refused it|did not properly respond[^(]*)\.? \(<host>:<port>\)`,
	// Perl: Can't connect to api.example.com:443
	`can't connect to <host>:<port>`,
	// wget
	`unable to resolve host address <q><host>`,
	`connecting to <host> \([^)]*\)\|[^|]*\|:<port>\.\.\. failed`,
	`cannot verify <host>'s certificate`,
	// ping, telnet, traceroute
	`(?:ping6?|traceroute|telnet): (?:cannot resolve )?<host>: (?:unknown host|name or service|temporary failure|no address|nodename)`,
	`(?:ping6?|traceroute|telnet): unknown host <host>`,
	// nslookup, host
	`server can't find <host>:`,
	`^host <host> not found: \d`,
	// apt
	`could not connect to <host>:<port> \(`,
	`unable to connect to <host>:(?:<port>|(?P<scheme>https?))`,
	`initiate the connection to <host>:<port>`,
	// Maven, Gradle and everybody who prints "name: reason"
	`<fqdn>: (?:name or service not known|temporary failure in name resolution|nodename nor servname|no address associated)`,
	// kubectl
	`connection to the server <host>(?::<port>)? was refused`,
	// Chrome console: GET https://api.example.com/ net::ERR_NAME_NOT_RESOLVED
	`<url>(?: \d+)?:? net::ERR_`,
	// Playwright, Puppeteer: net::ERR_NAME_NOT_RESOLVED at https://api.example.com/
	`net::ERR_[A-Z_]+ at <url>`,
	// The error pages of Chrome and Edge
	`<host><q>s (?:server IP|DNS) address could not be found`,
	`<host> (?:refused to connect|took too long to respond|unexpectedly closed the connection|didn<q>t send any data|sent an invalid response|redirected you too many times)`,
	`steal your information from <host> \(`,
	// The error pages of Firefox and Safari
	`(?:connect|connection) to the server at <host>(?::<port>)?`,
	`can<q>t (?:find|connect to|open the page) [^\n]*server <q><host>`,
)

// fallback catches unknown programs: a line that complains and has a URL in it.
var (
	complaint   = regexp.MustCompile(`(?i)error|fail|refused|timed? ?-?out|unreachable|reset by|certificate|\bssl\b|\btls\b|cannot|could ?n[o']t|unable`)
	network     = regexp.MustCompile(`(?i)could(?:n't| not) (?:resolve|connect)|getaddrinfo|no such host|name or service not known|name resolution|connection (?:refused|reset|timed out|closed|broken)|connect(?:ion)? ?time ?-?out|unreachable|\bE(?:CONN[A-Z]+|TIMEDOUT|NOTFOUND|AI_AGAIN|HOSTUNREACH|NETUNREACH)\b|certificate (?:verify failed|has expired)|ssl error|handshake fail`)
	deprecation = regexp.MustCompile(`(?i)deprecat`)
	anyURL      = regexp.MustCompile(blocks.Replace("<url>"))
	helpfulDocs = map[string]bool{"curl.se": true, "curl.haxx.se": true, "githubstatus.com": true}

	// notHosts are words that stand where a host could be.
	notHosts = map[string]bool{"a": true, "error": true, "failed": true, "failure": true, "for": true,
		"host": true, "hostname": true, "it": true, "name": true, "server": true, "that": true, "the": true,
		"this": true, "timeout": true, "unknown": true}
)

// oldPip does not say which host it could not reach, only that it is pip.
const oldPip = "<pip._vendor.urllib3.connection.HTTPSConnection object"

func compile(sources ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(sources))
	for i, src := range sources {
		out[i] = regexp.MustCompile(`(?im)` + blocks.Replace(src))
	}
	return out
}

// Extract finds the hosts that network errors in text complain about, in order
// of appearance and without duplicates.
func Extract(text string) []Target {
	type hit struct {
		at int
		t  Target
	}
	var hits []hit
	add := func(at int, t Target, err error) {
		if err != nil || helpfulDocs[t.Host] || notHosts[t.Host] {
			return
		}
		hits = append(hits, hit{at, t})
	}
	complaints := complaining(text)
	for _, re := range patterns {
		for _, m := range re.FindAllStringSubmatchIndex(complaints, -1) {
			t, err := fromMatch(re, complaints, m)
			add(m[0], t, err)
		}
	}
	// No program we know. Look for URLs, first where the text complains, then
	// everywhere, provided that it is about the network at all.
	for _, everywhere := range []bool{false, true} {
		if len(hits) > 0 || everywhere && !Complains(text) {
			break
		}
		at := 0
		for _, line := range strings.SplitAfter(text, "\n") {
			if (everywhere || complaint.MatchString(line)) && !deprecation.MatchString(line) {
				for _, m := range anyURL.FindAllStringIndex(line, -1) {
					t, err := Parse(strings.TrimRight(line[m[0]:m[1]], ".:;"))
					add(at+m[0], t, err)
				}
			}
			at += len(line)
		}
	}
	if len(hits) == 0 && strings.Contains(text, oldPip) {
		t, err := Parse("https://pypi.org")
		add(0, t, err)
	}

	slices.SortStableFunc(hits, func(a, b hit) int { return cmp.Compare(a.at, b.at) })
	var out []Target
	best := map[string]int{} // host → index in out
	for _, h := range hits {
		t := h.t
		if i, seen := best[t.Host]; seen {
			// "lookup x" knows only the name; "connect to x port 5432" knows more.
			if out[i].Guessed && !t.Guessed {
				out[i] = t
			}
			continue
		}
		best[t.Host] = len(out)
		out = append(out, t)
	}
	return preferNames(out)
}

// signs are the words of failure. Every network error has one of them, and most
// lines of build output have none.
var signs = []string{"error", "err_", "fail", "refused", "timeout", "timed out", "too long", "unreachable", "reset",
	"closed", "unable", "unknown", "can't", "can’t", "cannot", "not ", "n't", "n’t", "no such", "no answer", "no route",
	"dial ", "lookup ", "econn", "enotfound", "eai_again", "etimedout", "x509", "tls:", "certificate", "exception",
	"warning", "retrying", "accepting", "redirected", "steal your", "disconnected", "eof", "tcp/ip"}

// complaining returns the lines that have a sign of failure in them. Looking at
// nothing else keeps large logs cheap.
func complaining(text string) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(text, "\n") {
		lower := strings.ToLower(line)
		if slices.ContainsFunc(signs, func(sign string) bool { return strings.Contains(lower, sign) }) {
			b.WriteString(line)
		}
	}
	return b.String()
}

// Complains reports whether text has a network error in it, with or without a
// host.
func Complains(text string) bool { return network.MatchString(text) }

func fromMatch(re *regexp.Regexp, text string, m []int) (Target, error) {
	group := func(name string) string {
		i := re.SubexpIndex(name)
		if i < 0 || m[2*i] < 0 {
			return ""
		}
		return text[m[2*i]:m[2*i+1]]
	}
	if url := group("url"); url != "" {
		return Parse(strings.TrimRight(url, ".:;"))
	}
	host := strings.TrimRight(group("host"), ".-")
	if rest, ok := strings.CutPrefix(host, "_mongodb._tcp."); ok {
		return Parse("mongodb+srv://" + rest)
	}
	addr := bracket(strings.Trim(host, "[]"))
	if port := group("port"); port != "" {
		addr += ":" + port
	}
	if scheme := group("scheme"); scheme != "" {
		addr = strings.ToLower(scheme) + "://" + addr
	}
	return Parse(addr)
}

// preferNames drops bare IP addresses when the same text also names a host:
// "example.com (203.0.113.7), port 443" is one problem, not two.
func preferNames(ts []Target) []Target {
	var names []Target
	for _, t := range ts {
		if _, isIP := t.IP(); !isIP {
			names = append(names, t)
		}
	}
	if len(names) > 0 {
		return names
	}
	return ts
}
