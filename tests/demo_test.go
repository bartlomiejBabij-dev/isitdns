package tests

import (
	"context"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bartlomiejBabij-dev/isitdns/tests/lab"
)

// The terminal at the top of the README is an animated image. It is drawn from
// what the program prints in two of the scenarios.
const (
	columns, lines        = 80, 24 // the size of the screen in characters
	charWidth, lineHeight = 8.4, 19.0
	marginX, marginY      = 18.0, 58.0 // of the first character's baseline
	imageWidth            = 2*marginX + columns*charWidth
	imageHeight           = marginY + lines*lineHeight - 4
)

// film is an animation in the making. Its scenes play one after the other,
// forever. Viewers that do not animate images see the end of the first scene.
type film struct {
	body, css strings.Builder
	scenes    int
	now       float64 // seconds since the start
	length    float64
}

// TestDemo keeps docs/demo.svg in line with the program.
func TestDemo(t *testing.T) {
	t.Parallel()
	play := func(f *film) {
		for _, code := range []string{"private-name", "ssh-blocked"} {
			n := slices.IndexFunc(allScenarios(), func(s scenario) bool { return s.code == code && s.shell != "" })
			s := allScenarios()[n]
			net := lab.New(t)
			s.world(net)
			a := appOf(net, s.stdin)
			a.Color = true
			f.scene(s.shell, s.stdin, strings.TrimPrefix(a.run(context.Background()).stdout, s.stdin))
		}
	}
	rehearsal := &film{length: 1}
	play(rehearsal) // to learn how long it takes
	f := &film{length: rehearsal.now}
	play(f)
	check(t, "../docs/demo.svg", f.String())
}

// scene types a command, shows what the program in front of the pipe complains
// about, and then the report.
func (f *film) scene(command, complaint, report string) {
	f.scenes++
	start, typed := f.now, f.now+0.8+0.05*float64(len(command))
	complained := typed + 0.5
	reported := complained + 1.6
	f.now = reported + 8

	screen := []string{"\x1b[2m$\x1b[0m \x1b[1m" + command + "\x1b[0m"}
	screen = append(screen, wrapped(complaint)...)
	before := len(screen)
	screen = append(screen, wrapped(strings.TrimRight(report, "\n"))...)

	first := f.scenes == 1
	fmt.Fprintf(&f.body, `<g class="%s"><g class="%s">`+"\n", f.show(start, f.now, first),
		f.move("translateY", -max(0, float64(len(screen)-lines))*lineHeight, reported, reported, 1))
	f.draw(screen[:1], 0)
	// A cover slides off the command, so that it seems to be typed.
	x, y, width := marginX+2*charWidth, marginY-14, float64(len(command))*charWidth
	fmt.Fprintf(&f.body, `<g class="%s"><rect class="bg" x="%.1f" y="%.1f" width="%d" height="18"/>`, f.move("translateX", width, start+0.8, typed, len(command)), x, y, columns*10)
	fmt.Fprintf(&f.body, `<rect class="%s cursor" x="%.1f" y="%.1f" width="8" height="17"/></g>`+"\n", f.show(start, complained, false), x, y)
	fmt.Fprintf(&f.body, `<g class="%s">`+"\n", f.show(complained, f.now, true))
	f.draw(screen[1:before], 1)
	fmt.Fprintf(&f.body, `</g><g class="%s">`+"\n", f.show(reported, f.now, true))
	f.draw(screen[before:], before)
	f.body.WriteString("</g></g></g>\n")
}

// show returns a class for things that are visible from one time to another.
func (f *film) show(from, to float64, still bool) string {
	name := fmt.Sprintf("s%d", strings.Count(f.css.String(), "@keyframes")+1)
	opacity := 0
	if still {
		opacity = 1
	}
	fmt.Fprintf(&f.css, ".%s{opacity:%d;animation:%s %.1fs step-end infinite}@keyframes %s{0%%{opacity:0}%s{opacity:1}%s{opacity:0}}\n",
		name, opacity, name, f.length, name, f.percent(from), f.percent(to))
	return name
}

// move returns a class for things that change their place between two times.
func (f *film) move(how string, distance, from, to float64, steps int) string {
	name := fmt.Sprintf("s%d", strings.Count(f.css.String(), "@keyframes")+1)
	there := fmt.Sprintf("%s(%.1fpx)", how, distance)
	fmt.Fprintf(&f.css, ".%s{transform:%s;animation:%s %.1fs infinite}@keyframes %s{0%%,%s{transform:none;animation-timing-function:steps(%d)}%s,100%%{transform:%s}}\n",
		name, there, name, f.length, name, f.percent(from), steps, f.percent(to+0.01), there)
	return name
}

func (f *film) percent(at float64) string { return fmt.Sprintf("%.2f%%", 100*at/f.length) }

var (
	color = regexp.MustCompile("\x1b\\[([0-9;]*)m")
	gap   = regexp.MustCompile(` {2,}`)
	class = map[string]string{"1": "b", "2": "d", "1;31": "r", "1;32": "g", "1;33": "y"}
)

// draw puts lines on the screen, piece by piece, because fonts disagree about
// the width of a space.
func (f *film) draw(screen []string, row int) {
	for i, line := range screen {
		column, style := 0, ""
		for line != "" {
			text, next := line, ""
			if at := color.FindStringSubmatchIndex(line); at != nil {
				text, next, line = line[:at[0]], line[at[2]:at[3]], line[at[1]:]
			} else {
				line = ""
			}
			for text != "" {
				piece, space := text, ""
				if at := gap.FindStringIndex(text); at != nil {
					piece, space = text[:at[0]], text[at[0]:at[1]]
				}
				text = text[len(piece)+len(space):]
				width := utf8.RuneCountInString(piece)
				if strings.TrimSpace(piece) != "" {
					fmt.Fprintf(&f.body, `<text x="%.1f" y="%.0f"`, marginX+float64(column)*charWidth, marginY+float64(row+i)*lineHeight)
					if width > 1 {
						fmt.Fprintf(&f.body, ` textLength="%.1f"`, float64(width)*charWidth)
					}
					if style != "" {
						fmt.Fprintf(&f.body, ` class="%s"`, style)
					}
					fmt.Fprintf(&f.body, ">%s</text>\n", html.EscapeString(piece))
				}
				column += width + len(space)
			}
			style = class[next]
		}
	}
}

// wrapped splits text into lines the way a terminal does.
func wrapped(text string) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		for !strings.Contains(line, "\x1b") && utf8.RuneCountInString(line) > columns {
			runes := []rune(line)
			out, line = append(out, string(runes[:columns])), string(runes[columns:])
		}
		out = append(out, line)
	}
	return out
}

func (f *film) String() string {
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="img" aria-label="isitdns in a terminal">
<style>
text{font:14px ui-monospace,SFMono-Regular,Menlo,Consolas,"DejaVu Sans Mono","Liberation Mono",monospace;fill:#d1d7e0;white-space:pre}
.b{font-weight:bold;fill:#fff}.d{fill:#8b949e}.r{font-weight:bold;fill:#ff7b72}.g{font-weight:bold;fill:#56d364}.y{font-weight:bold;fill:#e3b341}
.bg{fill:#0d1117}.cursor{fill:#d1d7e0}
%s@media (prefers-reduced-motion:reduce){*{animation:none!important}}
</style>
<rect class="bg" x="0.5" y="0.5" width="%.0f" height="%.0f" rx="9" stroke="#3d444d"/>
<circle cx="20" cy="20" r="6" fill="#ff5f57"/><circle cx="40" cy="20" r="6" fill="#febc2e"/><circle cx="60" cy="20" r="6" fill="#28c840"/>
<clipPath id="screen"><rect x="1" y="44" width="%.0f" height="%.0f"/></clipPath>
<g clip-path="url(#screen)">
%s</g>
</svg>
`, imageWidth, imageHeight, imageWidth, imageHeight, f.css.String(), imageWidth-1, imageHeight-1, imageWidth-2, imageHeight-50, f.body.String())
}
