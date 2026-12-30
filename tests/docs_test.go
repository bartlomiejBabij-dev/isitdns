package tests

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
)

var update = flag.Bool("update", false, "rewrite docs/ and the examples in README.md")

// timing is the only thing in a report that changes from run to run. It can be
// missing altogether: the clock of Windows is too coarse for the fastest steps.
var timing = regexp.MustCompile(`[ ]*(<1 ms|under 1 ms|\d+ ms|\d+\.\d s|\d+ seconds)\b`)

// drawnTiming is the same in the image, where its place depends on its width.
var drawnTiming = regexp.MustCompile(`<text [^>]*>(&lt;1 ms|\d+ ms|\d+\.\d s)</text>\n`)

func sameButForTiming(a, b string) bool {
	strip := func(s string) string { return timing.ReplaceAllString(drawnTiming.ReplaceAllString(s, ""), "") }
	return strip(a) == strip(b)
}

// example is a scenario as it looks in a terminal.
func (s scenario) command() string {
	if s.shell != "" {
		return "$ " + s.shell
	}
	return strings.TrimSpace("$ isitdns " + s.args)
}

var (
	runExamples sync.Once
	printed     []string
)

// examples returns what each scenario prints. They run only once.
func examples(t *testing.T) []string {
	runExamples.Do(func() {
		all := allScenarios()
		printed = make([]string, len(all))
		var wg sync.WaitGroup
		slots := make(chan bool, 12) // more at once would show in the timings
		for n, s := range all {
			wg.Add(1)
			slots <- true
			go func() {
				defer func() { <-slots; wg.Done() }()
				stdout := s.run(t).stdout
				fits(t, strings.TrimPrefix(stdout, s.stdin))
				printed[n] = s.command() + "\n" + strings.TrimRight(stdout, "\n") + "\n"
			}()
		}
		wg.Wait()
	})
	return printed
}

// TestVerdictsDoc keeps docs/verdicts.md in line with the program.
func TestVerdictsDoc(t *testing.T) {
	t.Parallel()
	const path = "../docs/verdicts.md"
	var b strings.Builder
	b.WriteString("# Every answer isitdns can give\n\n" +
		"Real output from a [fake internet](../tests/lab) that is broken in one way at a time.\n" +
		"Written by `make docs`, checked by `make test`.\n")
	n := 0
	for _, c := range chapters {
		fmt.Fprintf(&b, "\n## %s\n", c.title)
		for _, s := range c.scenarios {
			fmt.Fprintf(&b, "\n### `%s`\n\n%s Exit code %d.\n\n```console\n%s```\n", s.code, s.about, s.exit, examples(t)[n])
			n++
		}
	}
	check(t, path, b.String())
}

var consoleBlock = regexp.MustCompile("(?s)```console\n(.*?)```")

// TestReadme keeps the examples in README.md in line with the program.
func TestReadme(t *testing.T) {
	t.Parallel()
	const path = "../README.md"
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blocks := 0
	want := consoleBlock.ReplaceAllStringFunc(string(text), func(block string) string {
		blocks++
		shown := consoleBlock.FindStringSubmatch(block)[1]
		command, _, _ := strings.Cut(shown, "\n")
		found := ""
		for _, example := range examples(t) { // some scenarios have the same command
			if strings.HasPrefix(example, command+"\n") && (found == "" || sameButForTiming(example, shown)) {
				found = example
			}
		}
		if found == "" {
			t.Errorf("no scenario starts with: %s", command)
			return block
		}
		return "```console\n" + found + "```"
	})
	if blocks == 0 {
		t.Error("there are no examples")
	}
	check(t, path, want)
}

// check compares a file with what it should contain, or writes it.
func check(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	switch {
	case err == nil && sameButForTiming(string(got), want):
	case *update:
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	case err != nil:
		t.Fatal(err)
	default:
		t.Errorf("%s is out of date, run: make docs", path)
	}
}
