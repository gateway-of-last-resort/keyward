package kit

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/app"
)

// RightMargin is the gap every screen keeps between its content and the right
// side of the frame.
const RightMargin = 2

// StripControl drops control characters from text read off disk before it is
// drawn: a CR would send the cursor back over the row, an escape sequence
// would drive the terminal. Every string from a file goes through it.
func StripControl(s string) string { return app.StripControl(s) }

// Width is the number of terminal cells s takes, styling excluded.
func Width(s string) int { return lipgloss.Width(s) }

// FitLeft shortens s to n runes, cutting the head and marking the cut with
// "…": for paths, whose end is the informative part.
func FitLeft(s string, n int) string {
	if n <= 1 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return "…" + string(runes[len(runes)-(n-1):])
}

// FitRight shortens s to n runes, keeping the head and marking the cut with "…".
func FitRight(s string, n int) string {
	if n <= 1 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n-1]) + "…"
}

// Pad right-pads s with spaces to w runes, cutting it when longer.
func Pad(s string, w int) string {
	runes := []rune(s)
	if len(runes) >= w {
		return string(runes[:w])
	}
	return s + strings.Repeat(" ", w-len(runes))
}

// PadStyled right-pads an already styled s to w cells.
func PadStyled(s string, w int) string {
	if n := lipgloss.Width(s); n < w {
		return s + strings.Repeat(" ", w-n)
	}
	return s
}

// Wrap breaks s into lines of at most width runes, at spaces where it can and
// mid-word where a word is longer than a line. Newlines in s are kept.
func Wrap(s string, width int) []string {
	if width <= 0 {
		return []string{s}
	}
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			lines = append(lines, "")
			continue
		}
		var line []rune
		for _, word := range words {
			wr := []rune(word)
			for len(wr) > 0 {
				space := width - len(line)
				if len(line) > 0 {
					space--
				}
				if space <= 0 {
					lines = append(lines, string(line))
					line = nil
				}
				switch {
				case len(line) == 0 && len(wr) <= width:
					line, wr = append(line, wr...), nil
				case len(line) == 0:
					lines = append(lines, string(wr[:width]))
					wr = wr[width:]
				case len(wr) <= space:
					line = append(append(line, ' '), wr...)
					wr = nil
				default:
					lines = append(lines, string(line))
					line = nil
				}
			}
		}
		if len(line) > 0 {
			lines = append(lines, string(line))
		}
	}
	return lines
}

// Dash shows an unknown value: "-" for "".
func Dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// None shows an empty list: "none" for "".
func None(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// YesNo shows a yes/no fact, "-" when it is not known.
func YesNo(v, known bool) string {
	switch {
	case !known:
		return "-"
	case v:
		return "yes"
	}
	return "no"
}

var home, _ = os.UserHomeDir()

// DisplayPath shows p with the home directory as ~, on every platform.
func DisplayPath(p string) string {
	return displayPathFrom(home, p)
}

func displayPathFrom(home, p string) string {
	if home == "" || p == "" {
		return p
	}
	if p == home {
		return "~"
	}
	if rest, ok := strings.CutPrefix(p, home+string(filepath.Separator)); ok {
		return "~" + string(filepath.Separator) + rest
	}
	return p
}

// RelPath shows p relative to dir when it is inside it (a key in the SSH
// directory is just its name), and as DisplayPath otherwise.
func RelPath(dir, p string) string {
	if dir != "" {
		rel, err := filepath.Rel(dir, p)
		up := rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
		if err == nil && rel != "." && !up && !filepath.IsAbs(rel) {
			return rel
		}
	}
	return DisplayPath(p)
}
