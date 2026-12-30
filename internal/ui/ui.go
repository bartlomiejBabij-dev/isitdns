// Package ui prints reports for people and for programs.
package ui

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bartlomiejBabij-dev/isitdns/internal/verdict"
)

// Options control how much a report shows, and how.
type Options struct {
	Color   bool
	Verbose bool // every resolver, address, certificate and redirect
}

const (
	textWidth = 76 // paragraphs are wrapped here
	timeAt    = 47 // durations start this far behind the start of the text
)

type paint func(string) string

func painter(on bool, code string) paint {
	return func(s string) string {
		if !on || s == "" {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
}

// Report prints the layers, then the verdict.
func Report(w io.Writer, v verdict.Verdict, o Options) {
	var (
		bold, dim          = painter(o.Color, "1"), painter(o.Color, "2")
		red, green, yellow = painter(o.Color, "1;31"), painter(o.Color, "1;32"), painter(o.Color, "1;33")
	)
	marks := map[verdict.Status]string{
		verdict.Good: green("✓"), verdict.Warn: yellow("!"), verdict.Bad: red("✗"), verdict.Skipped: dim("·"),
	}

	v = harmless(v)
	fmt.Fprintf(w, "\n  %s\n\n", bold(v.Target))
	for _, r := range v.Rows {
		text := r.Text
		if r.Status == verdict.Skipped {
			text = dim(text)
		} else {
			text += dim(timeAfter(text, r.Took))
		}
		fmt.Fprintf(w, "  %s  %-5s  %s\n", marks[r.Status], r.Layer, text)
		if o.Verbose || r.Open {
			for i, line := range lineUp(r.Details) {
				line = strings.TrimRight(line+timeAfter(line, r.Details[i].Took), " ")
				fmt.Fprintf(w, "            %s\n", dim(line))
			}
		}
	}

	accent := red
	if v.Works {
		accent = green
		if len(v.Fix) > 0 {
			accent = yellow
		}
	}
	answer, rest, _ := strings.Cut(v.Headline, ". ")
	if rest != "" {
		answer += ". "
	}
	fmt.Fprintf(w, "\n  %s%s\n", bold(answer), accent(rest))

	if v.Why != "" {
		fmt.Fprintln(w)
		for _, line := range wrap(v.Why, textWidth) {
			fmt.Fprintf(w, "  %s\n", line)
		}
	}
	if v.Who != "" || len(v.Fix) > 0 {
		fmt.Fprintln(w)
	}
	if v.Who != "" {
		fmt.Fprintf(w, "  %s   %s\n", bold("Who"), v.Who)
	}
	for i, fix := range v.Fix {
		label := bold("Fix")
		if i > 0 {
			label = "   "
		}
		fmt.Fprintf(w, "  %s   %s\n", label, fix)
	}
	if len(v.Notes) > 0 {
		fmt.Fprintln(w)
		for _, note := range v.Notes {
			for i, line := range wrap(note, textWidth-6) {
				label := dim("Note")
				if i > 0 {
					label = "    "
				}
				fmt.Fprintf(w, "  %s  %s\n", label, line)
			}
		}
	}
	fmt.Fprintln(w)
}

// timeAfter is what has to follow text to put a duration into its column.
func timeAfter(text string, took time.Duration) string {
	if took <= 0 {
		return ""
	}
	return strings.Repeat(" ", max(2, timeAt-utf8.RuneCountInString(text))) + fmt.Sprintf("%8s", verdict.Brief(took))
}

// lineUp puts the cells of several lines below each other.
func lineUp(details []verdict.Detail) []string {
	width := map[int]int{}
	for _, d := range details {
		for i, cell := range d.Cells {
			width[i] = max(width[i], utf8.RuneCountInString(cell))
		}
	}
	lines := make([]string, len(details))
	for i, d := range details {
		for j, cell := range d.Cells {
			if j > 0 {
				lines[i] += "  "
			}
			lines[i] += fmt.Sprintf("%-*s", width[j], cell)
		}
	}
	return lines
}

// harmless replaces everything invisible. Reports quote names from certificates
// and DNS, and a hostile server could hide terminal commands in them.
func harmless(v verdict.Verdict) verdict.Verdict {
	clean := func(s string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsPrint(r) {
				return r
			}
			return '\uFFFD'
		}, s)
	}
	all := func(list []string) []string {
		out := make([]string, len(list))
		for i, s := range list {
			out[i] = clean(s)
		}
		return out
	}
	v.Target, v.Headline, v.Why, v.Who = clean(v.Target), clean(v.Headline), clean(v.Why), clean(v.Who)
	v.Fix, v.Notes = all(v.Fix), all(v.Notes)
	v.Rows = slices.Clone(v.Rows)
	for i, r := range v.Rows {
		v.Rows[i].Text, v.Rows[i].Details = clean(r.Text), slices.Clone(r.Details)
		for j, d := range r.Details {
			v.Rows[i].Details[j].Cells = all(d.Cells)
		}
	}
	return v
}

func wrap(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	return append(lines, line)
}

type jsonLayer struct {
	Layer   string       `json:"layer"`
	Status  string       `json:"status"`
	Text    string       `json:"text"`
	Millis  int64        `json:"ms"`
	Details []jsonDetail `json:"details,omitempty"`
}

type jsonDetail struct {
	Text   string `json:"text"`
	Millis int64  `json:"ms,omitempty"`
}

type jsonReport struct {
	Target   string      `json:"target"`
	IsItDNS  bool        `json:"is_it_dns"`
	Works    bool        `json:"works"`
	Verdict  string      `json:"verdict"`
	Headline string      `json:"headline"`
	Why      string      `json:"why,omitempty"`
	Who      string      `json:"who,omitempty"`
	Fix      []string    `json:"fix,omitempty"`
	Notes    []string    `json:"notes,omitempty"`
	Layers   []jsonLayer `json:"layers"`
}

// JSON prints the report for programs.
func JSON(w io.Writer, v verdict.Verdict) error {
	out := jsonReport{Target: v.Target, IsItDNS: v.DNS, Works: v.Works, Verdict: v.Code, Headline: v.Headline,
		Why: v.Why, Who: v.Who, Fix: v.Fix, Notes: v.Notes}
	for _, r := range v.Rows {
		layer := jsonLayer{Layer: strings.ToLower(r.Layer), Status: string(r.Status), Text: r.Text, Millis: r.Took.Milliseconds()}
		for _, d := range r.Details {
			layer.Details = append(layer.Details, jsonDetail{strings.Join(d.Cells, " "), d.Took.Milliseconds()})
		}
		out.Layers = append(out.Layers, layer)
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// Spinner shows on one line what is going on right now. A nil Spinner does
// nothing, so callers need not care whether there is a terminal.
type Spinner struct {
	w    io.Writer
	mu   sync.Mutex
	text string
	stop chan struct{}
	done chan struct{}
}

// Spin starts a spinner that writes to w.
func Spin(w io.Writer) *Spinner {
	s := &Spinner{w: w, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		tick := time.NewTicker(80 * time.Millisecond)
		defer tick.Stop()
		for frame := 0; ; frame++ {
			select {
			case <-s.stop:
				fmt.Fprint(w, "\r\x1b[K")
				return
			case <-tick.C:
				s.mu.Lock()
				text := s.text
				s.mu.Unlock()
				if text != "" {
					fmt.Fprintf(w, "\r\x1b[K  %c  %s", []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")[frame%10], text)
				}
			}
		}
	}()
	return s
}

// Say changes the text.
func (s *Spinner) Say(text string) {
	if s == nil {
		return
	}
	if utf8.RuneCountInString(text) > 70 {
		text = string([]rune(text)[:69]) + "…"
	}
	s.mu.Lock()
	s.text = text
	s.mu.Unlock()
}

// Stop removes the line. The spinner cannot be used afterwards.
func (s *Spinner) Stop() {
	if s == nil {
		return
	}
	close(s.stop)
	<-s.done
}

// IsTerminal reports whether f is a screen or a keyboard rather than a file or
// a pipe.
func IsTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// WantColor decides by the usual conventions: https://no-color.org.
func WantColor(f *os.File) bool {
	return os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && IsTerminal(f) && enableANSI(f)
}
