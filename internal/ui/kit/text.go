package kit

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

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

// FitLeft shortens s to n cells, cutting the head and marking the cut with
// "…": for paths, whose end is the informative part. Wide characters (CJK,
// emoji) take two cells, so a cut between them leaves the result a cell short.
func FitLeft(s string, n int) string {
	w := Width(s)
	if n <= 1 || w <= n {
		return s
	}
	// TruncateLeft keeps a wide character it would split, so cut one more
	// cell until the result fits.
	for cut := w - (n - 1); ; cut++ {
		if out := "…" + ansi.TruncateLeft(s, cut, ""); Width(out) <= n {
			return out
		}
	}
}

// FitRight shortens s to n cells, keeping the head and marking the cut with "…".
func FitRight(s string, n int) string {
	if n <= 1 || Width(s) <= n {
		return s
	}
	return ansi.Truncate(s, n, "…")
}

// FitMiddle shortens s to n cells, keeping its head and, longer, its tail,
// with "…" in between: for a sentence whose end matters as much as its start.
func FitMiddle(s string, n int) string {
	w := Width(s)
	if n <= 2 || w <= n {
		return s
	}
	head := (n - 1) / 3
	return ansi.Truncate(s, head, "") + FitLeft(s, n-head)
}

// Pad right-pads s with spaces to exactly w cells, cutting it when longer.
func Pad(s string, w int) string {
	if Width(s) > w {
		s = ansi.Truncate(s, w, "")
	}
	return s + strings.Repeat(" ", max(w-Width(s), 0))
}

// PadStyled right-pads an already styled s to w cells.
func PadStyled(s string, w int) string {
	if n := lipgloss.Width(s); n < w {
		return s + strings.Repeat(" ", w-n)
	}
	return s
}

// Wrap breaks s into lines of at most width cells, at spaces where it can and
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
		line, lw := "", 0
		flush := func() {
			lines = append(lines, line)
			line, lw = "", 0
		}
		for _, word := range words {
			for word != "" {
				ww := Width(word)
				switch {
				case lw == 0 && ww <= width:
					line, lw, word = word, ww, ""
				case lw == 0:
					// One pass over the word: cutting it a line at a time
					// rescans the rest each time, which a 2 MB known_hosts
					// line makes quadratic.
					parts := strings.Split(ansi.Hardwrap(word, width, false), "\n")
					if parts[0] == "" && len(parts) > 1 { // a two-cell character in a one-cell line
						parts = parts[1:]
					}
					last := len(parts) - 1
					lines = append(lines, parts[:last]...)
					line, lw, word = parts[last], Width(parts[last]), ""
				case lw+1+ww <= width:
					line, lw, word = line+" "+word, lw+1+ww, ""
				default:
					flush()
				}
			}
		}
		if lw > 0 {
			flush()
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

// ShortenHome is DisplayPath for the paths inside a sentence or a command.
func ShortenHome(text string) string { return shortenHomeIn(home, text) }

func shortenHomeIn(home, text string) string {
	if home == "" {
		return text
	}
	words := strings.Split(text, " ")
	for i, w := range words {
		words[i] = displayPathFrom(home, w)
	}
	return strings.Join(words, " ")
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
