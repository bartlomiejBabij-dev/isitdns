// Package cli is the command line: flags, input, output and exit codes.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/probe"
	"github.com/bartlomiejBabij-dev/isitdns/internal/target"
	"github.com/bartlomiejBabij-dev/isitdns/internal/ui"
	"github.com/bartlomiejBabij-dev/isitdns/internal/verdict"
)

// Exit codes. DNS uses port 53, so there was never really a choice.
const (
	ExitWorks  = 0
	ExitBroken = 1
	ExitUsage  = 2
	ExitDNS    = 53
)

const (
	maxTargets = 3         // hosts diagnosed from one pile of error messages
	maxInput   = 256 << 10 // bytes of piped output that are searched, from the end
)

const usage = `isitdns finds out why a connection fails. Usually it's DNS.

Usage:
  isitdns                        is it my own connection?
  isitdns github.com             a host, a URL, host:port or a connection string
  npm install 2>&1 | isitdns     find the culprit in the output of any program

Flags:
  -v, --verbose      show every DNS server, address, certificate and redirect
  -q, --quiet        print the verdict only
  -w, --wait 2m      keep trying until it works or the time is up
      --timeout 5s   patience per step
      --private      contact nobody but your DNS servers and the host itself
      --direct       ignore HTTP_PROXY and HTTPS_PROXY
      --json         print a report for programs
      --no-color     print without colors
      --version      print the version

Exit codes:
  0  it works      1  broken, but it's not DNS
  2  bad usage    53  it's DNS
`

// App is one run of the program. Everything it touches can be replaced, which
// is how the tests run it against a fake internet.
type App struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Piped          bool // Stdin is a pipe or a file
	Color          bool // Stdout is a terminal with colors
	Spin           bool // Stderr is a terminal with colors
	Prober         *probe.Prober
	RetryAfter     time.Duration // pause between attempts with --wait
	Version        string

	verbose, quiet, json bool
	wait                 time.Duration
}

// New returns an App connected to the real world.
func New(version string) *App {
	return &App{
		Stdin:      os.Stdin,
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
		Piped:      isPiped(os.Stdin),
		Color:      ui.WantColor(os.Stdout),
		Spin:       ui.WantColor(os.Stderr),
		Prober:     probe.New(),
		RetryAfter: time.Second,
		Version:    version,
	}
}

func isPiped(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && (info.Mode()&os.ModeNamedPipe != 0 && !isPty(f) || info.Mode().IsRegular())
}

// Run does what args ask for and returns the exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("isitdns", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // errors are printed below, in one line
	var noColor, showVersion bool
	fs.BoolVar(&a.verbose, "v", false, "")
	fs.BoolVar(&a.verbose, "verbose", false, "")
	fs.BoolVar(&a.quiet, "q", false, "")
	fs.BoolVar(&a.quiet, "quiet", false, "")
	fs.BoolVar(&a.json, "json", false, "")
	fs.DurationVar(&a.wait, "w", 0, "")
	fs.DurationVar(&a.wait, "wait", 0, "")
	fs.DurationVar(&a.Prober.Timeout, "timeout", a.Prober.Timeout, "")
	fs.BoolVar(&a.Prober.Private, "private", false, "")
	fs.BoolVar(&a.Prober.Direct, "direct", false, "")
	fs.BoolVar(&noColor, "no-color", false, "")
	fs.BoolVar(&showVersion, "version", false, "")

	// The flag package stops at the first argument. People don't, so keep going.
	var words []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fmt.Fprint(a.Stdout, usage)
				return ExitWorks
			}
			return a.complain(plain.Replace(err.Error()))
		}
		if fs.NArg() == 0 {
			break
		}
		words, rest = append(words, fs.Arg(0)), fs.Args()[1:]
	}
	if showVersion {
		fmt.Fprintln(a.Stdout, "isitdns", a.Version)
		return ExitWorks
	}
	if a.Prober.Timeout <= 0 || a.wait < 0 {
		return a.complain("--timeout and --wait need a positive duration such as 5s")
	}
	a.Color = a.Color && !noColor
	a.Prober.UserAgent = "isitdns/" + a.Version

	switch {
	case len(words) > 0:
		targets, err := parse(words)
		if err != nil {
			return a.complain(err.Error())
		}
		return a.checkAll(ctx, targets)
	case a.Piped:
		return a.checkInput(ctx)
	}
	return a.checkSelf(ctx)
}

// plain rewords the complaints of the flag package. Durations are the only
// values it parses here.
var plain = strings.NewReplacer(
	"flag provided but not defined", "unknown flag",
	"parse error", "it needs a unit, such as 5s or 2m",
)

func (a *App) checkSelf(ctx context.Context) int {
	if a.Prober.Private {
		return a.complain("--private needs a target, because the self check asks a public server")
	}
	return a.check(ctx, a.Prober.Self)
}

// parse accepts targets, or an error message with or without quotes around it.
func parse(words []string) ([]target.Target, error) {
	if text := strings.Join(words, " "); !allTargets(words) {
		if found := target.Extract(text); len(found) > 0 {
			return found[:min(len(found), maxTargets)], nil
		}
		if strings.ContainsAny(strings.Join(words, ""), " \t\n") || target.Complains(text) {
			return nil, errNoHost
		}
	}
	out := make([]target.Target, len(words))
	for i, word := range words {
		t, err := target.Parse(word)
		if err != nil {
			return nil, err
		}
		out[i] = t
	}
	return out, nil
}

var errNoHost = errors.New("that mentions no host, so tell me which one: isitdns HOST:PORT")

// allTargets reports whether no word looks like it was meant as prose.
func allTargets(words []string) bool {
	for _, word := range words {
		inside := strings.Trim(word, ".:")
		if strings.ContainsAny(word, " \t\n") || len(words) > 1 && !strings.ContainsAny(inside, ".:/") && word != "localhost" {
			return false
		}
	}
	return true
}

// checkInput passes the piped output of another program through and then
// diagnoses the hosts it complained about.
func (a *App) checkInput(ctx context.Context) int {
	show := a.Stdout
	if a.quiet || a.json {
		show = io.Discard
	}
	var last tail
	n, err := io.Copy(io.MultiWriter(show, &last), a.Stdin)
	if err != nil {
		return a.complain("cannot read the input: " + err.Error())
	}
	if n == 0 { // an empty pipe, as in cron jobs and CI
		return a.checkSelf(ctx)
	}
	text := string(last.bytes())
	targets := target.Extract(text)
	switch {
	case len(targets) > 0:
		return a.checkAll(ctx, targets[:min(len(targets), maxTargets)])
	case target.Complains(text):
		return a.complain("I see a network error, but no host, so tell me: isitdns HOST:PORT")
	}
	fmt.Fprintln(a.Stderr, "It's not DNS. There is no network error in that output.")
	return ExitWorks
}

// tail keeps the last maxInput bytes: that is where the error is.
type tail struct{ buf []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > 2*maxInput {
		t.buf = append(t.buf[:0], t.bytes()...)
	}
	return len(p), nil
}

func (t *tail) bytes() []byte { return t.buf[max(0, len(t.buf)-maxInput):] }

func (a *App) checkAll(ctx context.Context, targets []target.Target) int {
	code := ExitWorks
	for _, t := range targets {
		c := a.check(ctx, func(ctx context.Context) *probe.Facts { return a.Prober.Run(ctx, t) })
		if ctx.Err() != nil {
			return c
		}
		code = max(code, c) // DNS wins, as always
	}
	return code
}

// check runs one diagnosis, or many of them with --wait, and prints the last.
func (a *App) check(ctx context.Context, diagnose func(context.Context) *probe.Facts) int {
	var spinner *ui.Spinner
	if a.Spin && !a.quiet && !a.json {
		spinner = ui.Spin(a.Stderr)
	}
	var v verdict.Verdict
	start, said := time.Now(), ""
	for {
		a.Prober.Progress = spinner.Say
		if v.Headline != "" {
			a.Prober.Progress = nil // keep the reason for waiting on screen
			spinner.Say(fmt.Sprintf("waiting (%s)  %s", time.Since(start).Round(time.Second), v.Headline))
			if spinner == nil && !a.quiet && v.Headline != said {
				said = v.Headline
				fmt.Fprintln(a.Stderr, "waiting:", said)
			}
		}
		v = verdict.Judge(diagnose(ctx), a.Prober.Now())
		if v.Works || ctx.Err() != nil || time.Since(start)+a.RetryAfter > a.wait {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(a.RetryAfter):
		}
	}
	spinner.Stop()
	if ctx.Err() != nil {
		return 130 // what the shell expects after Ctrl-C
	}

	switch {
	case a.json:
		if err := ui.JSON(a.Stdout, v); err != nil {
			return a.complain(err.Error())
		}
	case a.quiet:
		fmt.Fprintln(a.Stdout, v.Headline)
	default:
		ui.Report(a.Stdout, v, ui.Options{Color: a.Color, Verbose: a.verbose})
	}
	switch {
	case v.Works:
		return ExitWorks
	case v.DNS:
		return ExitDNS
	}
	return ExitBroken
}

func (a *App) complain(problem string) int {
	fmt.Fprintf(a.Stderr, "isitdns: %s\nTry: isitdns --help\n", problem)
	return ExitUsage
}
