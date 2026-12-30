package tests

import (
	"context"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bartlomiejBabij-dev/isitdns/tests/lab"
)

func expect(t *testing.T, got output, exit int, parts ...string) {
	t.Helper()
	if got.exit != exit {
		t.Errorf("exit code %d, want %d", got.exit, exit)
	}
	for _, part := range parts {
		if !strings.Contains(words(got.stdout+got.stderr), words(part)) {
			t.Errorf("%q is missing", part)
		}
	}
	fits(t, got.stdout+got.stderr)
	if t.Failed() {
		t.Logf("stdout:\n%s\nstderr:\n%s", got.stdout, got.stderr)
	}
}

// fits makes sure that a terminal of the usual size shows text without breaking
// its lines.
func fits(t *testing.T, text string) {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if n := utf8.RuneCountInString(line); n > 80 {
			t.Errorf("%d columns are too many: %s", n, line)
		}
	}
}

// words undoes line wrapping and columns.
func words(text string) string { return strings.Join(strings.Fields(text), " ") }

func TestHelpAndVersion(t *testing.T) {
	net := lab.New(t)
	for _, flag := range []string{"-h", "--help"} {
		got := run(net, "", flag)
		expect(t, got, 0, "Usage:", "Exit codes:")
		if got.stderr != "" {
			t.Errorf("help was asked for, so it belongs on stdout, not here: %s", got.stderr)
		}
	}
	if got := run(net, "", "--version"); got.stdout != "isitdns 1.2.3\n" || got.exit != 0 {
		t.Errorf("got %+v", got)
	}
	if dialed := net.Dialed(); len(dialed) > 0 {
		t.Errorf("no reason to connect to %v", dialed)
	}
}

func TestBadUsage(t *testing.T) {
	for args, reason := range map[string]string{
		"--nope":                      "unknown flag: -nope",
		"--wait 5 example.com":        `invalid value "5" for flag -wait: it needs a unit, such as 5s or 2m`,
		"--timeout 0s example.com":    "positive duration",
		"--wait -5s example.com":      "positive duration",
		"--private":                   "--private needs a target",
		"example.com:99999":           `"99999" is not a port number`,
		"https://":                    "the hostname is missing",
		"example.com exa_mple..com":   "empty part",
		"connection refused, help me": "mentions no host",
	} {
		net := lab.New(t)
		got := run(net, "", strings.Fields(args)...)
		if got.exit != 2 || got.stdout != "" || !strings.HasPrefix(got.stderr, "isitdns: ") || !strings.Contains(got.stderr, reason) {
			t.Errorf("isitdns %s: got %+v, want exit code 2 and %q", args, got, reason)
		}
		if dialed := net.Dialed(); len(dialed) > 0 {
			t.Errorf("isitdns %s: connected to %v before looking at the arguments", args, dialed)
		}
	}
}

func TestFlagsMayComeLast(t *testing.T) {
	got := run(lab.New(t), "", "example.com", "--quiet", "example.com:443", "--timeout=2s")
	expect(t, got, 0)
	if want := "It's not DNS. example.com works from here.\nIt's not DNS. https://example.com works from here.\n"; got.stdout != want {
		t.Errorf("got %q, want %q", got.stdout, want)
	}
}

func TestSeveralTargets(t *testing.T) {
	t.Parallel()
	got := run(lab.New(t), "", "-q", "example.com", "example.com:8080", "gihtub.com", "example.com")
	expect(t, got, 53, "example.com works", "port 8080", "That domain doesn't exist.") // the worst news wins, and DNS is the worst
	if n := strings.Count(got.stdout, "\n"); n != 4 {
		t.Errorf("got %d verdicts", n)
	}
}

func TestPastedError(t *testing.T) {
	t.Parallel()
	const message = "curl: (6) Could not resolve host: gihtub.com"
	for _, args := range [][]string{{message}, strings.Fields(message)} { // with quotes and without
		expect(t, run(lab.New(t), "", args...), 53, "did you mean github.com?")
	}
}

func TestPipe(t *testing.T) {
	t.Parallel()
	const log = "building...\nError: getaddrinfo ENOTFOUND api.gihtub.com\nError: connect ECONNREFUSED 127.0.0.1:5432\nbye\n"
	got := run(lab.New(t), log)
	if !strings.HasPrefix(got.stdout, log+"\n  api.gihtub.com\n") {
		t.Error("the input has to come out again, followed by the report")
	}
	expect(t, got, 53, "did you mean api.github.com?")

	for _, flag := range []string{"--quiet", "--json"} { // these two are for scripts
		if got := run(lab.New(t), log, flag); strings.Contains(got.stdout, "building") {
			t.Errorf("%s shows the input:\n%s", flag, got.stdout)
		}
	}
}

func TestPipeWithoutNetworkErrors(t *testing.T) {
	net := lab.New(t)
	const log = "added 214 packages in 3s\n"
	got := run(net, log)
	expect(t, got, 0, "It's not DNS. There is no network error in that output.")
	if got.stdout != log {
		t.Errorf("stdout is %q", got.stdout)
	}
	expect(t, run(net, "httpx.ConnectError: [Errno -2] Name or service not known\n"), 2, "I see a network error, but no host", "isitdns HOST:PORT")
	if dialed := net.Dialed(); len(dialed) > 0 {
		t.Errorf("no reason to connect to %v", dialed)
	}
}

// TestPipeWithLongLogs checks that only the end counts, where the error is, and
// that nobody has to read fifty reports.
func TestPipeWithLongLogs(t *testing.T) {
	t.Parallel()
	log := "curl: (6) Could not resolve host: old.example.com\n" + strings.Repeat("downloading https://cdn.example.com/a.tgz\n", 20_000)
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		log += "curl: (6) Could not resolve host: " + name + ".example.com\n"
	}
	got := run(lab.New(t), log)
	report := strings.TrimPrefix(got.stdout, log)
	if len(report) == len(got.stdout) {
		t.Fatal("the input was not passed through")
	}
	if n := strings.Count(report, "It's DNS."); n != 3 || strings.Contains(report, "old.example.com") {
		t.Errorf("got %d reports:\n%s", n, report)
	}
	expect(t, output{exit: got.exit}, 53)
}

func TestEmptyPipe(t *testing.T) { // as in cron jobs and CI
	t.Parallel()
	app := appOf(lab.New(t), "")
	app.Piped = true
	got := app.run(context.Background())
	expect(t, got, 0, "Your internet connection works.")
}

func TestJSON(t *testing.T) {
	t.Parallel()
	got := run(lab.New(t), "", "--json", "example.com", "example.com:8080")
	dec := json.NewDecoder(strings.NewReader(got.stdout))
	dec.DisallowUnknownFields()
	var verdicts []string
	for {
		var report struct {
			Target, Verdict, Headline, Why, Who string
			IsItDNS                             bool `json:"is_it_dns"`
			Works                               bool
			Fix, Notes                          []string
			Layers                              []struct {
				Layer, Status, Text string
				MS                  int
				Details             []struct {
					Text string
					MS   int
				}
			}
		}
		if err := dec.Decode(&report); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("%v in %s", err, got.stdout)
		}
		var layers []string
		for _, l := range report.Layers {
			layers = append(layers, l.Layer+"="+l.Status)
		}
		verdicts = append(verdicts, report.Target+" "+report.Verdict+" "+strings.Join(layers, " "))
	}
	want := []string{"example.com ok dns=ok tcp=ok tls=ok http=ok", "http://example.com:8080 port-closed dns=ok tcp=fail http=skipped"}
	if !slices.Equal(verdicts, want) || got.exit != 1 {
		t.Errorf("got %q and exit code %d", verdicts, got.exit)
	}
}

func TestVerbose(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	net.Web("203.0.113.7:80", nil, http.RedirectHandler("https://example.com/home?session=secret", http.StatusFound))
	got := run(net, "", "-v", "http://example.com")
	expect(t, got, 0, "1.1.1.1", "Cloudflare", "203.0.113.7 ", "1. http://example.com/", "2. https://example.com/home")
	if strings.Contains(got.stdout, "secret") {
		t.Error("the query of a redirect may hold a token and does not belong here")
	}
	expect(t, run(net, "", "-v", "https://example.com"), 0, "1. example.com, issued by R11, valid until 14 August 2026", "2. R11, issued by ISRG Root X1", "names: example.com")
}

func TestColor(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		color bool
		args  []string
		want  bool
	}{{true, nil, true}, {true, []string{"--no-color"}, false}, {false, nil, false}} {
		app := appOf(lab.New(t), "")
		app.Color = c.color
		got := app.run(context.Background(), append(c.args, "example.com")...)
		if strings.Contains(got.stdout, "\x1b[") != c.want {
			t.Errorf("%+v: %q", c, got.stdout)
		}
	}
}

func TestSpinner(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	net.Router.Delay(300 * time.Millisecond)
	app := appOf(net, "")
	app.Spin = true
	got := app.run(context.Background(), "example.com")
	if !strings.Contains(got.stderr, "asking DNS about example.com") || !strings.HasSuffix(got.stderr, "\r\x1b[K") {
		t.Errorf("stderr is %q", got.stderr)
	}
	if strings.Contains(got.stdout, "asking") {
		t.Error("progress belongs on stderr")
	}
}

func TestWaitUntilItWorks(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	net.Name("api.example.com", "203.0.113.20")
	net.Up("203.0.113.20")
	time.AfterFunc(400*time.Millisecond, func() { net.Site("api.example.com", "203.0.113.20", lab.Status(204)) })
	got := run(net, "", "--wait", "20s", "api.example.com")
	expect(t, got, 0, "waiting: It's not DNS. Nothing listens on port 443.", "api.example.com works from here.")
	if n := strings.Count(got.stderr, "waiting:"); n != 1 {
		t.Errorf("said the same thing %d times", n)
	}
}

func TestWaitGivesUp(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	start := time.Now()
	expect(t, run(net, "", "--wait", "300ms", "example.com:8080"), 1, "Nothing listens on port 8080.")
	if took := time.Since(start); took < 200*time.Millisecond || took > 5*time.Second {
		t.Errorf("gave up after %v", took)
	}
}

func TestInterrupt(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	net.Silence("203.0.113.7:443")
	net.Silence("203.0.113.7:80")
	net.Prober.Timeout = 30 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	got := runContext(ctx, net, "", "example.com", "example.com")
	if got.exit != 130 || got.stdout != "" || time.Since(start) > 5*time.Second {
		t.Errorf("after Ctrl-C: %+v in %v", got, time.Since(start))
	}
}

// TestPrivate checks the promise of --private: only the target, the DNS server
// of this machine and nobody else.
func TestPrivate(t *testing.T) {
	t.Parallel()
	for _, s := range allScenarios() {
		if s.args == "" || strings.Contains(s.args, "refused to connect") {
			continue
		}
		t.Run(s.code, func(t *testing.T) {
			t.Parallel()
			net := lab.New(t)
			s.world(net)
			run(net, "", append(strings.Fields(s.args), "--private")...)
			for _, addr := range net.Dialed() {
				for _, stranger := range []string{"1.1.1.1:", "8.8.8.8:", "9.9.9.9:", "104.16.132.229:", "203.0.113.80:"} {
					if strings.HasPrefix(addr, stranger) {
						t.Errorf("%s: contacted %s", s.args, addr)
					}
				}
			}
		})
	}
}

func TestInternalNamesStayInternal(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	run(net, "", "db:5432", "https://wiki.corp/start", "nas.local", "vault.acme.internal")
	if asked := net.Public.Asked(); len(asked) > 0 {
		t.Errorf("public DNS servers were asked about %q", asked)
	}
	run(net, "", "gihtub.com")
	if asked := net.Public.Asked(); !slices.Contains(asked, "gihtub.com") {
		t.Errorf("no second opinion: %q", asked)
	}
}

func TestRedirectToBrokenHost(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	net.Site("example.com", "203.0.113.7", http.RedirectHandler("https://login.gihtub.com/start?token=secret", http.StatusFound))
	got := run(net, "", "example.com")
	expect(t, got, 53, "✗  HTTP   redirects to https://login.gihtub.com/start, which fails",
		"example.com redirects to https://login.gihtub.com/start, and that is", "did you mean login.github.com?")
	if strings.Contains(got.stdout, "secret") {
		t.Error("the token is in the report")
	}
}

func TestLoginPageInFrontOfTarget(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	portal := net.Authority(pkix.Name{CommonName: "hotspot"}, nil)
	net.Web("203.0.113.7:443", portal.Cert("login.hotel.example"), lab.Status(200))
	net.Web("104.16.132.229:80", nil, http.RedirectHandler("http://login.hotel.example/", http.StatusFound))
	expect(t, run(net, "", "example.com"), 1, "A login page is in the way.")
}

func TestWorkingProxy(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	net.Proxy("192.168.1.8:3128", http.StatusOK)
	got := run(net, "", "example.com")
	expect(t, got, 0, "·  DNS    left to the proxy", "✓  PROXY  http://192.168.1.8:3128 lets you through",
		"example.com works from here.", "Note  Checked through your proxy http://192.168.1.8:3128 (HTTPS_PROXY)")
	if asked := net.Router.Asked(); len(asked) > 0 {
		t.Errorf("the proxy resolves names, but DNS was asked about %q", asked)
	}
	expect(t, run(net, "", "--direct", "example.com"), 0, "✓  DNS    203.0.113.7")
	expect(t, run(net, ""), 0, "Your internet connection works.")
}

// TestSelfCheckBehindStrictProxy checks that a refusal is not mistaken for a
// login page.
func TestSelfCheckBehindStrictProxy(t *testing.T) {
	t.Parallel()
	for status, want := range map[int]output{
		403: {stdout: "Your internet connection works.", exit: 0},
		407: {stdout: "Your proxy wants a password.", exit: 1},
		502: {stdout: "Your proxy can't reach the site.", exit: 1},
	} {
		net := lab.New(t)
		net.Proxy("192.168.1.8:3128", status)
		expect(t, run(net, ""), want.exit, want.stdout)
	}
}

func TestSelfCheckWithBlockedName(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	net.Router.Say("cp.cloudflare.com", lab.Record{Addrs: []string{"0.0.0.0"}})
	expect(t, run(net, ""), 0, "!  DNS    answers, but blocks cp.cloudflare.com", "Your internet connection works.",
		"Your DNS server blocks cp.cloudflare.com, so this could not check for a login")
}

// TestLocalNames covers names that are meant to lead back to this machine.
func TestLocalNames(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	net.Name("app.example.com", "127.0.0.1") // like localtest.me
	net.Up("127.0.0.1")
	expect(t, run(net, "", "http://app.example.com:3000"), 1, "Nothing on this machine listens on port 3000.")

	net = lab.New(t)
	net.Pin("example.com", "127.0.0.1")
	net.Web("127.0.0.1:443", net.CA.Cert("example.com"), lab.Status(200))
	expect(t, run(net, "", "example.com"), 0, "example.com works from here.", "The address comes from /etc/hosts, not from DNS.")
}

func TestGreeting(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	net.Serve("203.0.113.7:22", says("SSH-2.0-OpenSSH_9.6\r\n"))
	expect(t, run(net, "", "ssh://example.com"), 0, "port 22 is open, says “SSH-2.0-OpenSSH_9.6”", "example.com:22 works from here.")
}

// TestHostileServer hides terminal commands in everything a server can name.
func TestHostileServer(t *testing.T) {
	t.Parallel()
	const evil = "\x1b]0;pwned\x07\u202e"
	net := lab.New(t)
	ca := net.Authority(pkix.Name{Organization: []string{evil}, CommonName: evil}, nil)
	net.Web("203.0.113.7:443", ca.Cert("example.com"), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	net.Serve("203.0.113.7:22", says(evil+"\r\n"))
	net.Record("alias.example.com", lab.Record{Alias: evil + ".example.org"})
	for _, args := range []string{"example.com", "example.com:22", "alias.example.com"} {
		for _, format := range []string{"-v", "--json"} {
			got := run(net, "", format, args)
			if strings.ContainsAny(got.stdout, "\x1b\x07") || format == "-v" && strings.Contains(got.stdout, "\u202e") {
				t.Errorf("%s %s lets control characters through: %q", format, args, got.stdout)
			}
		}
	}
}

func TestResolverThatRefuses(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	net.Router.Refuse()
	expect(t, run(net, "", "example.com"), 53, "Your DNS server 192.168.1.1 refuses to answer you.", "1.1.1.1 does, and says 203.0.113.7.")
}

func TestManyAddresses(t *testing.T) {
	t.Parallel()
	net := lab.New(t)
	net.Prober.Timeout = 5 * time.Second // nobody should have to wait that long
	net.Record("example.net", lab.Record{Addrs: []string{"203.0.113.20", "203.0.113.21", "203.0.113.22"}})
	net.Web("203.0.113.21:443", net.CA.Cert("example.net"), lab.Status(200))
	expect(t, run(net, "", "example.net"), 0, "port 443 is open on 1 of 3 addresses", "2 of 3 addresses do not work (203.0.113.20 and 203.0.113.22)")
}

// TestHiddenDNSServers is what Windows looks like: the system can resolve
// names, but does not say which servers it asks.
func TestHiddenDNSServers(t *testing.T) {
	t.Parallel()
	for want, breakIt := range map[string]func(*lab.Internet){
		"example.com works from here.":                                              func(*lab.Internet) {},
		"Your DNS server does not answer. 1.1.1.1 does, and says 203.0.113.7.":      func(i *lab.Internet) { i.Silence("192.168.1.1:53") },
		"Your DNS server cannot look up this name. 1.1.1.1 has no trouble":          func(i *lab.Internet) { i.Router.Fail() },
		"example.com is an alias (CNAME) of www.example.com, which does not exist.": func(i *lab.Internet) { i.Record("example.com", lab.Record{Alias: "www.example.com"}) },
	} {
		net := lab.New(t)
		breakIt(net)
		net.HideDNS()
		got := run(net, "", "example.com")
		if !strings.Contains(words(got.stdout), want) {
			t.Errorf("%q is missing in:\n%s", want, got.stdout)
		}
	}
}
