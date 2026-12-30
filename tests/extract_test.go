package tests

import (
	"net"
	"strings"
	"testing"

	"github.com/bartlomiejBabij-dev/isitdns/internal/target"
)

type message struct{ program, want, text string }

// messages are what programs really print when they cannot connect.
var messages = []message{
	{"curl, no such host", "api.example.com", `curl: (6) Could not resolve host: api.example.com`},
	{"curl, port closed", "db.example.com:5433", `curl: (7) Failed to connect to db.example.com port 5433 after 0 ms: Couldn't connect to server`},
	{"curl, IPv6", "[2001:db8::7]:5433", `curl: (7) Failed to connect to 2001:db8::7 port 5433 after 21 ms: Couldn't connect to server`},
	{"curl, TLS", "https://github.com", `curl: (35) LibreSSL SSL_connect: SSL_ERROR_SYSCALL in connection to github.com:443`},
	{"git", "https://git.example.com/a/b.git", `fatal: unable to access 'https://git.example.com/a/b.git/': Could not resolve host: git.example.com`},
	{"git, certificate", "https://git.example.com/a/b.git", `fatal: unable to access 'https://git.example.com/a/b.git/': SSL certificate problem: unable to get local issuer certificate`},
	{"gh", "api.github.com", "error connecting to api.github.com\ncheck your internet connection or https://githubstatus.com"},
	{"ssh, no such host", "bastion.example.com", `ssh: Could not resolve hostname bastion.example.com: Temporary failure in name resolution`},
	{"ssh, port closed", "bastion.example.com:22", `ssh: connect to host bastion.example.com port 22: Connection timed out`},
	{"ssh, kicked out", "203.0.113.7:22", "kex_exchange_identification: Connection closed by remote host\nConnection closed by 203.0.113.7 port 22"},
	{"nc", "localhost:5433", `nc: connect to localhost (127.0.0.1) port 5433 (tcp) failed: Connection refused`},
	{"wget, no such host", "dl.example.com", "--2026-06-15 10:42:00--  https://dl.example.com/x.tgz\n" +
		"Resolving dl.example.com (dl.example.com)... failed: Name or service not known.\nwget: unable to resolve host address 'dl.example.com'"},
	{"wget, port closed", "localhost:9999", "Connecting to localhost (localhost)|127.0.0.1|:9999... failed: Connection refused."},
	{"wget, certificate", "dl.example.com", `ERROR: cannot verify dl.example.com's certificate, issued by 'CN=R11,O=Let\'s Encrypt,C=US':`},
	{"ping", "printer.example.com", `ping: printer.example.com: Name or service not known`},
	{"ping on macOS", "printer.example.com", `ping: cannot resolve printer.example.com: Unknown host`},
	{"ping, old", "printer.example.com", `ping: unknown host printer.example.com`},
	{"ping, short name", "db", `ping: db: Temporary failure in name resolution`},
	{"nslookup", "api.example.com", "Server:\t\t127.0.0.53\nAddress:\t127.0.0.53#53\n\n** server can't find api.example.com: NXDOMAIN"},
	{"host", "api.example.com", `Host api.example.com not found: 3(NXDOMAIN)`},

	{"Node, no such host", "api.example.com", "Error: getaddrinfo ENOTFOUND api.example.com\n    at GetAddrInfoReqWrap.onlookupall [as oncomplete] (node:dns:122:26) {\n  code: 'ENOTFOUND',\n  hostname: 'api.example.com'\n}"},
	{"Node, DNS trouble", "api.example.com", `Error: getaddrinfo EAI_AGAIN api.example.com`},
	{"Node, port closed", "127.0.0.1:5432", "Error: connect ECONNREFUSED 127.0.0.1:5432\n    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1638:16)"},
	{"Node, IPv6", "http://[::1]:3000", `Error: connect ECONNREFUSED ::1:3000`},
	{"Node, both localhosts", "[::1]:27017 127.0.0.1:27017", `MongoServerSelectionError: connect ECONNREFUSED ::1:27017, connect ECONNREFUSED 127.0.0.1:27017`},
	{"Node, SRV record", "mongodb+srv://cluster0.ab1cd.mongodb.net", `Error: querySrv ENOTFOUND _mongodb._tcp.cluster0.ab1cd.mongodb.net`},
	{"Node, timeout", "https://api.example.com", `ConnectTimeoutError: Connect Timeout Error (attempted address: api.example.com:443, timeout: 10000ms)`},
	{"Node, wrong certificate", "api.example.com", `Error [ERR_TLS_CERT_ALTNAME_INVALID]: Hostname/IP does not match certificate's altnames: Host: api.example.com. is not in the cert's altnames: DNS:*.example.org`},
	{"npm", "https://registry.example.com/left-pad", "npm error code ENOTFOUND\nnpm error network request to https://registry.example.com/left-pad failed, reason: getaddrinfo ENOTFOUND registry.example.com\n" +
		"npm error network This is a problem related to network connectivity."},
	{"Prisma", "localhost:5432", "Error: P1001: Can't reach database server at `localhost:5432`\n\nPlease make sure your database server is running at `localhost:5432`."},
	{"Prisma, old", "localhost:5432", "Error: P1001: Can't reach database server at `localhost`:`5432`"},
	{"Playwright", "https://app.example.com", "page.goto: net::ERR_NAME_NOT_RESOLVED at https://app.example.com/\nCall log:\n  - navigating to \"https://app.example.com/\", waiting until \"load\""},

	{"Python requests", "https://api.example.com", `requests.exceptions.ConnectionError: HTTPSConnectionPool(host='api.example.com', port=443): Max retries exceeded with url: /v1 (Caused by NameResolutionError("HTTPSConnection(host='api.example.com', port=443): Failed to resolve 'api.example.com' ([Errno -2] Name or service not known)"))`},
	{"Python requests, port closed", "http://localhost:9000", `requests.exceptions.ConnectionError: HTTPConnectionPool(host='localhost', port=9000): Max retries exceeded with url: / (Caused by NewConnectionError("HTTPConnection(host='localhost', port=9000): Failed to establish a new connection: [Errno 111] Connection refused"))`},
	{"Python aiohttp", "https://api.example.com", `aiohttp.client_exceptions.ClientConnectorDNSError: Cannot connect to host api.example.com:443 ssl:default [Name or service not known]`},
	{"Python asyncpg", "127.0.0.1:5432", `ConnectionRefusedError: [Errno 111] Connect call failed ('127.0.0.1', 5432)`},
	{"Python redis", "localhost:6379", `redis.exceptions.ConnectionError: Error 111 connecting to localhost:6379. Connection refused.`},
	{"Python psycopg", "db.example.com", `psycopg.OperationalError: failed to resolve host 'db.example.com': [Errno -2] Name or service not known`},
	{"Python PyMongo", "localhost:27017", `pymongo.errors.ServerSelectionTimeoutError: localhost:27017: [Errno 111] Connection refused (configured timeouts: socketTimeoutMS: 20000.0ms, connectTimeoutMS: 20000.0ms), Timeout: 30s`},
	{"Python PyMongo, SRV record", "mongodb+srv://cluster0.ab1cd.mongodb.net", `pymongo.errors.ConfigurationError: The DNS query name does not exist: _mongodb._tcp.cluster0.ab1cd.mongodb.net.`},
	{"Python PyMySQL", "db.example.com", `pymysql.err.OperationalError: (2003, "Can't connect to MySQL server on 'db.example.com' ([Errno -2] Name or service not known)")`},
	{"Python boto3, AWS CLI", "https://s3.eu-west-9.amazonaws.com", `botocore.exceptions.EndpointConnectionError: Could not connect to the endpoint URL: "https://s3.eu-west-9.amazonaws.com/"`},
	{"Celery", "127.0.0.1:5672", `[ERROR/MainProcess] consumer: Cannot connect to amqp://guest:**@127.0.0.1:5672//: [Errno 111] Connection refused.`},
	{"uv", "https://pypi.example.com/simple/requests", "error: Request failed after 3 retries in 10.8s\n  Caused by: Failed to fetch: `https://pypi.example.com/simple/requests/`\n" +
		"  Caused by: error sending request for url (https://pypi.example.com/simple/requests/)\n  Caused by: dns error\n  Caused by: failed to lookup address information: Name or service not known"},

	{"Go", "https://api.example.com/v1", `Get "https://api.example.com/v1": dial tcp: lookup api.example.com on 127.0.0.53:53: no such host`},
	{"Go, port closed", "db.internal:5432", `dial tcp db.internal:5432: connect: connection refused`},
	{"Go, IPv6", "[::1]:5432", `dial tcp [::1]:5432: connect: connection refused`},
	{"Go, certificate", "https://api.example.com/v1", `Get "https://api.example.com/v1": tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time 2026-06-15T12:00:00Z is after 2026-06-01T00:00:00Z`},
	{"go get", "https://proxy.golang.org/example.com/x/@v/list", `go: module example.com/x: Get "https://proxy.golang.org/example.com/x/@v/list": dial tcp: lookup proxy.golang.org on 127.0.0.53:53: server misbehaving`},
	{"Docker", "https://registry-1.docker.io/v2", `Error response from daemon: Get "https://registry-1.docker.io/v2/": dial tcp: lookup registry-1.docker.io on 192.168.65.7:53: no such host`},
	{"Docker, daemon", "http://build.example.com:2375", `failed to connect to the docker API at tcp://build.example.com:2375: lookup build.example.com on 127.0.0.53:53: no such host`},
	{"kubectl, no such host", "k8s.example.com", `Unable to connect to the server: dial tcp: lookup k8s.example.com on 127.0.0.53:53: no such host`},
	{"kubectl, no config", "http://localhost:8080", `The connection to the server localhost:8080 was refused - did you specify the right host or port?`},
	{"Rust", "https://api.example.com/v1", `error sending request for url (https://api.example.com/v1): error trying to connect: dns error: failed to lookup address information`},

	{"psql, no such host", "db.example.com", `psql: error: could not translate host name "db.example.com" to address: Name or service not known`},
	{"psql, port closed", "localhost:5432", "psql: error: connection to server at \"localhost\" (127.0.0.1), port 5432 failed: Connection refused\n\tIs the server running on that host and accepting TCP/IP connections?"},
	{"psql, old", "localhost:5432", "could not connect to server: Connection refused\n\tIs the server running on host \"localhost\" (127.0.0.1) and accepting\n\tTCP/IP connections on port 5432?"},
	{"mysql, no such host", "db.example.com", `ERROR 2005 (HY000): Unknown MySQL server host 'db.example.com' (-2)`},
	{"mysql, port closed", "127.0.0.1:3306", `ERROR 2003 (HY000): Can't connect to MySQL server on '127.0.0.1:3306' (111)`},
	{"redis-cli", "localhost:6379", `Could not connect to Redis at localhost:6379: Connection refused`},
	{"MongoDB, old driver", "localhost:27017", `MongoNetworkError: failed to connect to server [localhost:27017] on first connect [Error: connect ECONNREFUSED 127.0.0.1:27017]`},

	{"Java", "api.example.com", `java.net.UnknownHostException: api.example.com`},
	{"Java, Netty", "api.example.com", `java.net.UnknownHostException: Failed to resolve 'api.example.com' [A(1)] after 3 queries`},
	{"Java, Netty, port closed", "localhost:6379", `io.netty.channel.AbstractChannel$AnnotatedConnectException: Connection refused: localhost/127.0.0.1:6379`},
	{"Java, PostgreSQL", "localhost:5432", `org.postgresql.util.PSQLException: Connection to localhost:5432 refused. Check that the hostname and port are correct and that the postmaster is accepting TCP/IP connections.`},
	{"Java, Apache HttpClient", "https://api.example.com", `org.apache.http.conn.HttpHostConnectException: Connect to api.example.com:443 [api.example.com/203.0.113.7] failed: Connection timed out`},
	{"Android, OkHttp", "https://api.example.com", `java.net.ConnectException: Failed to connect to api.example.com/203.0.113.7:443`},
	{"Kafka", "localhost:9092", `[Producer clientId=producer-1] Connection to node -1 (localhost/127.0.0.1:9092) could not be established. Node may not be available.`},
	{"Maven", "https://repo.example.com/maven2", `Could not transfer artifact com.example:lib:pom:1.0 from/to central (https://repo.example.com/maven2): repo.example.com: Name or service not known`},
	{"Gradle", "https://plugins.example.com/m2/x.pom", "> Could not GET 'https://plugins.example.com/m2/x.pom'.\n   > plugins.example.com: Temporary failure in name resolution"},
	{"DNS trouble in some JVM tool", "repo.example.com", `Caused by: repo.example.com: nodename nor servname provided, or not known`},
	{".NET", "https://api.example.com", `System.Net.Http.HttpRequestException: No such host is known. (api.example.com:443)`},
	{".NET, port closed", "https://localhost:5001", `System.Net.Http.HttpRequestException: Connection refused (localhost:5001)`},
	{".NET, PostgreSQL", "127.0.0.1:5432", `Npgsql.NpgsqlException (0x80004005): Failed to connect to 127.0.0.1:5432`},
	{"PowerShell", "api.example.com", `Invoke-WebRequest : The remote name could not be resolved: 'api.example.com'`},
	{"Ruby", "https://rubygems.example.com", "http.rb:1603:in `initialize': Failed to open TCP connection to rubygems.example.com:443 (getaddrinfo: Name or service not known) (Socket::ResolutionError)"},
	{"PHP", "db", `PDOException: PDO::__construct(): php_network_getaddresses: getaddrinfo for db failed: Name or service not known`},
	{"Laravel", "https://api.example.com/v1", `cURL error 60: SSL certificate problem: unable to get local issuer certificate (see https://curl.haxx.se/libcurl/c/libcurl-errors.html) for https://api.example.com/v1`},
	{"Perl", "https://api.example.com", `Can't connect to api.example.com:443 (Name or service not known)`},

	{"apt, no such host", "archive.ubuntu.com", "Err:1 http://archive.ubuntu.com/ubuntu noble InRelease\n  Temporary failure resolving 'archive.ubuntu.com'"},
	{"apt, no answer", "http://archive.ubuntu.com", `Could not connect to archive.ubuntu.com:80 (185.125.190.81), connection timed out`},
	{"apt, port by name", "http://archive.ubuntu.com", `Unable to connect to archive.ubuntu.com:http:`},
	{"apt, IPv6", "http://archive.ubuntu.com", `Cannot initiate the connection to archive.ubuntu.com:80 (2620:2d:4000:1::101). - connect (101: Network is unreachable)`},
	{"nginx", "http://127.0.0.1:3000/api", `2026/06/15 12:00:00 [error] 29#29: *1 connect() failed (111: Connection refused) while connecting to upstream, client: 172.17.0.1, server: , request: "GET /api HTTP/1.1", upstream: "http://127.0.0.1:3000/api", host: "localhost"`},
	{"nginx, Compose service", "app", `nginx: [emerg] host not found in upstream "app" in /etc/nginx/conf.d/default.conf:12`},

	{"Chrome console", "https://api.example.com/v1", `GET https://api.example.com/v1 net::ERR_NAME_NOT_RESOLVED`},
	{"Chrome, no such host", "wiki.example.com", "This site can’t be reached\nwiki.example.com’s server IP address could not be found.\nDNS_PROBE_FINISHED_NXDOMAIN"},
	{"Chrome, port closed", "http://localhost", "This site can’t be reached\nlocalhost refused to connect.\nERR_CONNECTION_REFUSED"},
	{"Chrome, certificate", "wiki.example.com", "Your connection is not private\nAttackers might be trying to steal your information from wiki.example.com (for example, passwords, messages, or credit cards).\nNET::ERR_CERT_DATE_INVALID"},
	{"Firefox", "http://localhost:5173", `Firefox can’t establish a connection to the server at localhost:5173.`},
	{"Firefox, no such host", "wiki.example.com", `We can’t connect to the server at wiki.example.com.`},
	{"Safari", "wiki.example.com", `Safari can’t open the page “wiki.example.com” because Safari can’t find the server “wiki.example.com”.`},

	{"several problems", "https://a.example.com b.example.com:22", "curl: (28) Failed to connect to a.example.com port 443 after 5001 ms: Timeout was reached\nssh: connect to host b.example.com port 22: Connection refused"},
}

// guesses are messages without a host in the usual place. A URL nearby has to
// do, unless something better turns up in the same output.
var guesses = []message{
	{"curl, certificate", "https://api.example.com/install", "curl: (60) SSL certificate problem: certificate has expired\n" +
		"More details here: https://curl.se/docs/sslcerts.html\nfatal: failed to download https://api.example.com/install"},
	{"pip", "https://pypi.org", `WARNING: Retrying (Retry(total=4, connect=None, read=None, redirect=None, status=None)) after connection broken by 'NewConnectionError('<pip._vendor.urllib3.connection.HTTPSConnection object at 0x7f788fd88ad0>: Failed to establish a new connection: [Errno -2] Name or service not known')': /simple/requests/`},
	{"pip, own index", "https://pypi.example.com/simple", "Looking in indexes: https://pypi.example.com/simple\n" +
		`WARNING: Retrying (Retry(total=4, connect=None, read=None, redirect=None, status=None)) after connection broken by 'NewConnectionError('<pip._vendor.urllib3.connection.HTTPSConnection object at 0x7f788fd88ad0>: Failed to establish a new connection: [Errno -2] Name or service not known')': /simple/requests/`},
	{"unknown program", "https://api.example.com/v2/ping", `[2026-06-15 12:00:00] ERROR sync failed: https://api.example.com/v2/ping returned nothing`},
}

func TestExtract(t *testing.T) {
	for _, m := range append(messages, guesses...) {
		t.Run(m.program, func(t *testing.T) {
			if got := labels(target.Extract(m.text)); got != m.want {
				t.Errorf("got  %s\nwant %s\nin   %s", got, m.want, m.text)
			}
		})
	}
}

// TestExtractInCompany adds the error of another program to each message.
func TestExtractInCompany(t *testing.T) {
	const other, host = "\nError: connect ECONNREFUSED 198.51.100.77:4444", "198.51.100.77:4444"
	for _, m := range messages {
		want := m.want
		if first := target.Extract(m.text)[0]; net.ParseIP(first.Host) != nil {
			want += " " + host // otherwise the name counts, not the address
		}
		if got := labels(target.Extract(m.text + other)); got != want {
			t.Errorf("%s: got %s, want %s", m.program, got, want)
		}
	}
}

func labels(targets []target.Target) string {
	var out []string
	for _, t := range targets {
		out = append(out, t.String())
	}
	return strings.Join(out, " ")
}

// TestExtractNothing feeds it output that is not about the network, or does
// not say which host it is about.
func TestExtractNothing(t *testing.T) {
	for _, text := range []string{
		"",
		"added 214 packages, and audited 215 packages in 3s\n\nfound 0 vulnerabilities",
		"npm warn deprecated glob@7.2.3: old versions fail, see https://github.com/isaacs/node-glob",
		"DNS lookup failed: timeout",
		"dns error: failed to lookup address information: Name or service not known",
		"getaddrinfo: Name or service not known",
		"httpx.ConnectError: [Errno -2] Name or service not known",
		"Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
		"Connection closed by UNKNOWN port 65535",
		"Successfully connected to the database",
		"cc1: error: unknown host compiler",
		strings.Repeat("a.", 100_000),
	} {
		if got := labels(target.Extract(text)); got != "" {
			t.Errorf("found %q in %.200q", got, text)
		}
	}
}
