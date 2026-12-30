package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/cli"
	"github.com/bartlomiejBabij-dev/isitdns/internal/verdict"
	"github.com/bartlomiejBabij-dev/isitdns/tests/lab"
)

// TestMain lets more tests run at once than there are processors, because most
// of them wait for a timeout. It also hides the machine the tests run on.
func TestMain(m *testing.M) {
	flag.Parse()
	flag.Set("test.parallel", "64")
	verdict.Platform = "linux"
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		os.Unsetenv(name)
	}
	os.Exit(m.Run())
}

type output struct {
	stdout, stderr string
	exit           int
}

// app is the program with its ears and mouth in the test's hands.
type app struct {
	*cli.App
	stdout, stderr bytes.Buffer
}

func appOf(net *lab.Internet, stdin string) *app {
	a := &app{}
	a.App = &cli.App{
		Stdin:      strings.NewReader(stdin),
		Stdout:     &a.stdout,
		Stderr:     &a.stderr,
		Piped:      stdin != "",
		Prober:     net.Prober,
		RetryAfter: 50 * time.Millisecond,
		Version:    "1.2.3",
	}
	return a
}

func (a *app) run(ctx context.Context, args ...string) output {
	exit := a.App.Run(ctx, args)
	return output{a.stdout.String(), a.stderr.String(), exit}
}

// run starts the program inside a fake internet.
func run(net *lab.Internet, stdin string, args ...string) output {
	return runContext(context.Background(), net, stdin, args...)
}

func runContext(ctx context.Context, net *lab.Internet, stdin string, args ...string) output {
	return appOf(net, stdin).run(ctx, args...)
}

func (s scenario) run(t *testing.T, flags ...string) output {
	t.Helper()
	net := lab.New(t)
	s.world(net)
	return run(net, s.stdin, append(flags, strings.Fields(s.args)...)...)
}

// TestScenarios breaks the fake internet in every way there is and checks that
// the program finds out what happened.
func TestScenarios(t *testing.T) {
	t.Parallel()
	for n, s := range allScenarios() {
		t.Run(fmt.Sprintf("%02d_%s", n, s.code), func(t *testing.T) {
			t.Parallel()
			got := s.run(t, "--json")
			var report struct {
				Verdict string
				IsItDNS bool `json:"is_it_dns"`
				Works   bool
				Who     string
				Fix     []string
			}
			if err := json.Unmarshal([]byte(got.stdout), &report); err != nil {
				t.Fatalf("%v in:\n%s%s", err, got.stdout, got.stderr)
			}
			if report.Verdict != s.code || got.exit != s.exit {
				t.Fatalf("got %q and exit code %d, want %q and %d\n%s", report.Verdict, got.exit, s.code, s.exit, got.stdout)
			}
			if wantDNS := s.exit == cli.ExitDNS || s.code == "slow-dns"; report.IsItDNS != wantDNS {
				t.Errorf("is_it_dns is %v", report.IsItDNS)
			}
			if !report.Works && (report.Who == "" || len(report.Fix) == 0) {
				t.Errorf("a failure must name somebody and something to do:\n%s", got.stdout)
			}
			if strings.Contains(got.stdout+got.stderr, "secret") {
				t.Errorf("a password or token got into the report:\n%s%s", got.stdout, got.stderr)
			}
		})
	}
}

// TestEveryVerdictHasAScenario reads the verdicts from the source code.
func TestEveryVerdictHasAScenario(t *testing.T) {
	files, err := os.ReadDir("../internal/verdict")
	if err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`(?:isDNS|notDNS|broken)\("([a-z0-9-]+)"`)
	count := 0
	for _, file := range files {
		source, err := os.ReadFile("../internal/verdict/" + file.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range code.FindAllStringSubmatch(string(source), -1) {
			count++
			if !slices.ContainsFunc(allScenarios(), func(s scenario) bool { return s.code == m[1] }) {
				t.Errorf("%s: no scenario leads to %q", file.Name(), m[1])
			}
		}
	}
	if count < 60 {
		t.Errorf("found only %d verdicts, so this test looks in the wrong place", count)
	}
}
