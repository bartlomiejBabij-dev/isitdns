package tests

import (
	"fmt"
	"strings"
	"testing"

	"github.com/bartlomiejBabij-dev/isitdns/internal/target"
)

func TestParse(t *testing.T) {
	for _, c := range []struct{ input, label, addr, speaks string }{
		// What people type.
		{"github.com", "github.com", "github.com:443", "tls http"},
		{" GitHub.com. ", "GitHub.com", "github.com:443", "tls http"},
		{"example.com:22", "example.com:22", "example.com:22", ""},
		{"example.com:8443", "https://example.com:8443", "example.com:8443", "tls http"},
		{"example.com:3000", "http://example.com:3000", "example.com:3000", "http"},
		{"example.com/health", "example.com/health", "example.com:443", "tls http"},
		{"localhost", "http://localhost", "localhost:80", "http"},
		{"localhost:5432", "localhost:5432", "localhost:5432", ""},
		{"db", "db", "db:443", "tls http"},

		// Addresses.
		{"1.1.1.1", "1.1.1.1", "1.1.1.1:443", "tls http"},
		{"::1", "http://[::1]", "[::1]:80", "http"},
		{"[::1]:3000", "http://[::1]:3000", "[::1]:3000", "http"},
		{"[2001:db8::1]:22", "[2001:db8::1]:22", "[2001:db8::1]:22", ""},
		{"::ffff:203.0.113.7", "::ffff:203.0.113.7", "203.0.113.7:443", "tls http"},

		// URLs, also with quotes from the shell or a chat around them.
		{`"https://example.com/a?token=secret#top"`, "https://example.com/a", "example.com:443", "tls http"},
		{"<http://example.com>", "http://example.com", "example.com:80", "http"},
		{"HTTPS://Example.com:8080/", "https://Example.com:8080", "example.com:8080", "tls http"},
		{"wss://example.com/socket", "https://example.com/socket", "example.com:443", "tls http"},
		{"tcp://example.com:9999", "example.com:9999", "example.com:9999", ""},

		// Connection strings.
		{"postgres://app:secret@db.example.com/shop", "db.example.com:5432", "db.example.com:5432", ""},
		{"postgresql+asyncpg://app:p@ss@db.example.com:6432/shop", "db.example.com:6432", "db.example.com:6432", ""},
		{"jdbc:postgresql://db.example.com/shop?user=app&password=secret", "db.example.com:5432", "db.example.com:5432", ""},
		{"jdbc:sqlserver://db.example.com:1433;databaseName=shop", "db.example.com:1433", "db.example.com:1433", ""},
		{"mysql://root@127.0.0.1/shop", "127.0.0.1:3306", "127.0.0.1:3306", ""},
		{"redis://:secret@cache:6379/0", "cache:6379", "cache:6379", ""},
		{"rediss://cache.example.com", "cache.example.com:6379", "cache.example.com:6379", "tls"},
		{"amqps://guest:guest@mq.example.com/%2f", "mq.example.com:5671", "mq.example.com:5671", "tls"},
		{"mongodb://a.example.com:27018,b.example.com/shop", "a.example.com:27018", "a.example.com:27018", ""},
		{"mongodb+srv://app:secret@cluster0.example.com/shop", "mongodb+srv://cluster0.example.com", "cluster0.example.com:27017", "tls"},

		// Git and SSH.
		{"git@github.com:org/repo.git", "github.com:22", "github.com:22", ""},
		{"git+ssh://git@github.com/org/repo", "github.com:22", "github.com:22", ""},
		{"root@203.0.113.7", "203.0.113.7:22", "203.0.113.7:22", ""},

		// Names in other scripts. The expected values come from Python's codec.
		{"żółw.pl", "żółw.pl", "xn--w-uga1v8h.pl:443", "tls http"},
		{"https://bücher.example/kasse", "https://bücher.example/kasse", "xn--bcher-kva.example:443", "tls http"},
		{"münchen.de", "münchen.de", "xn--mnchen-3ya.de:443", "tls http"},
		{"例え.jp", "例え.jp", "xn--r8jz45g.jp:443", "tls http"},
		{"例え。jp", "例え。jp", "xn--r8jz45g.jp:443", "tls http"},
		{"пример.рф", "пример.рф", "xn--e1afmkfd.xn--p1ai:443", "tls http"},
		{"ελληνικά.gr", "ελληνικά.gr", "xn--hxargifdar.gr:443", "tls http"},
		{"☃.net", "☃.net", "xn--n3h.net:443", "tls http"},
		{"日本語ドメイン名例.jp", "日本語ドメイン名例.jp", "xn--eckwd4c7cu47r2wfqw7a0ecl32k.jp:443", "tls http"},
	} {
		got, err := target.Parse(c.input)
		if err != nil {
			t.Errorf("%s: %v", c.input, err)
			continue
		}
		var speaks []string
		if got.TLS {
			speaks = append(speaks, "tls")
		}
		if got.HTTP {
			speaks = append(speaks, "http")
		}
		if got.String() != c.label || got.Addr() != c.addr || strings.Join(speaks, " ") != c.speaks {
			t.Errorf("%s:\ngot  %q %q %q\nwant %q %q %q", c.input, got.String(), got.Addr(), strings.Join(speaks, " "), c.label, c.addr, c.speaks)
		}
		if strings.Contains(fmt.Sprintf("%+v", got), "secret") && !strings.Contains(got.Path, "secret") {
			t.Errorf("%s: the password was kept: %+v", c.input, got)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for input, reason := range map[string]string{
		"":                                 "nothing to check",
		"https://":                         "hostname is missing",
		"exa mple.com":                     "it contains ' '",
		"example.com:http":                 "not a port number",
		"example.com:0":                    "not a port number",
		"example.com:65536":                "not a port number",
		"a..b":                             "empty part",
		"http://exa%6dple.com":             "it contains '%'",
		"zażółć gęślą.pl":                  "it contains ' '",
		"[::1":                             "closing bracket",
		"1:2:3":                            "not a hostname, a URL or an address",
		"gopher://example.com":             "default port of gopher://",
		strings.Repeat("a", 64) + ".com":   "longer than 63 characters",
		strings.Repeat("abcdefg.", 40):     "longer than 253 characters",
		"example.com\x1b]0;pwned\x07:8080": "it contains '\\x1b'",
	} {
		if got, err := target.Parse(input); err == nil {
			t.Errorf("%q was accepted as %+v", input, got)
		} else if !strings.Contains(err.Error(), reason) {
			t.Errorf("%q: got %q, want it to mention %q", input, err, reason)
		}
	}
}

func TestPrivateNames(t *testing.T) {
	for name, private := range map[string]bool{
		"db": true, "wiki.corp": true, "nas.local": true, "api.staging.internal": true, "box.tail1234.ts.net": true,
		"app.localhost": true, "localhost": true, "router.home.arpa": true,
		"example.com": false, "corp.example.com": false, "internal.dev": false, "10.0.0.5": false,
	} {
		got, err := target.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		if got.IsPrivateName() != private {
			t.Errorf("%s: private is %v", name, got.IsPrivateName())
		}
	}
}
