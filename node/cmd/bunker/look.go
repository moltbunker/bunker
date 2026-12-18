package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// look decides how text is dressed for one output. Text colours come from the
// terminal's own palette, so they stay readable on light and dark backgrounds.
// Colour never carries meaning alone: a word or a sign always goes with it.
type look struct {
	color  bool // the output is a terminal that takes colour
	pixels int  // colours for the drawn logo: 0, 256 or 1<<24
}

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGetTermios)
	return err == nil
}

func lookFor(w io.Writer, plain bool) look {
	f, ok := w.(*os.File)
	term := os.Getenv("TERM")
	if plain || !ok || os.Getenv("NO_COLOR") != "" || term == "" || term == "dumb" || !isTerminal(f) {
		return look{}
	}
	l := look{color: true}
	switch mode := os.Getenv("COLORTERM"); {
	case mode == "truecolor" || mode == "24bit":
		l.pixels = 1 << 24
	case strings.Contains(term, "256color"):
		l.pixels = 256
	}
	return l
}

func (l look) paint(code, s string) string {
	if !l.color || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (l look) red(s string) string  { return l.paint("31", s) }
func (l look) warn(s string) string { return l.paint("33", s) }
func (l look) soft(s string) string { return l.paint("2", s) }
func (l look) bold(s string) string { return l.paint("1", s) }

// command colours the word bunker at the start of a command, as the help does.
func (l look) command(s string) string {
	if rest, ok := strings.CutPrefix(s, "bunker"); ok {
		return l.red("bunker") + rest
	}
	return s
}

// dots shows three clones: a filled dot for each one that is alive.
func (l look) dots(alive, total int) string {
	return strings.Repeat("●", alive) + l.warn(strings.Repeat("○", max(total-alive, 0)))
}

func pad(s string, width int) string {
	if n := width - len([]rune(s)); n > 0 {
		return s + strings.Repeat(" ", n)
	}
	return s
}

func wrap(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && len([]rune(line))+1+len([]rune(word)) > width {
			lines = append(lines, line)
			line = word
		} else if line == "" {
			line = word
		} else {
			line += " " + word
		}
	}
	return append(lines, line)
}

const eyeShut = "170c10"

// logo draws the head with half blocks, two rows of pixels to a line. Every
// line is as wide as the drawing, so text can follow it. Without enough
// colours it returns nothing and the caller writes words instead.
func (l look) logo(rows []string, shut bool) []string {
	if l.pixels == 0 {
		return nil
	}
	cell := func(row string, x int) string {
		if 7*x+7 > len(row) || row[7*x] == ' ' {
			return ""
		}
		if row[7*x] == 'e' && shut {
			return eyeShut
		}
		return row[7*x+1 : 7*x+7]
	}
	width := 0
	for _, row := range rows {
		width = max(width, (len(row)+6)/7)
	}
	var out []string
	for y := 0; y < len(rows); y += 2 {
		var line strings.Builder
		below := ""
		if y+1 < len(rows) {
			below = rows[y+1]
		}
		for x := range width {
			top, bottom := cell(rows[y], x), cell(below, x)
			switch {
			case top == "" && bottom == "":
				line.WriteString(" ")
			case top == "":
				line.WriteString("\x1b[" + l.ink(bottom, 38) + "m▄\x1b[0m")
			case bottom == "":
				line.WriteString("\x1b[" + l.ink(top, 38) + "m▀\x1b[0m")
			default:
				line.WriteString("\x1b[" + l.ink(top, 38) + ";" + l.ink(bottom, 48) + "m▀\x1b[0m")
			}
		}
		out = append(out, line.String())
	}
	return out
}

// ink is the colour code for one pixel, as foreground (38) or background (48).
func (l look) ink(hex string, layer int) string {
	v, _ := strconv.ParseUint(hex, 16, 32)
	r, g, b := int(v>>16&255), int(v>>8&255), int(v&255)
	if l.pixels == 256 {
		return fmt.Sprintf("%d;5;%d", layer, 16+36*(r*6/256)+6*(g*6/256)+b*6/256)
	}
	return fmt.Sprintf("%d;2;%d;%d;%d", layer, r, g, b)
}

// plainLogo is the head in letters, with the eyes in red where colour works.
func (l look) plainLogo() []string {
	lines := strings.Split(logoPlain, "\n")
	for i, line := range lines {
		if first := strings.IndexByte(line, 'O'); first >= 0 && l.color {
			var b strings.Builder
			for j := 0; j < len(line); {
				k := j
				for k < len(line) && (line[k] == 'O') == (line[j] == 'O') {
					k++
				}
				if line[j] == 'O' {
					b.WriteString(l.red(line[j:k]))
				} else {
					b.WriteString(line[j:k])
				}
				j = k
			}
			lines[i] = b.String()
		}
	}
	return lines
}
