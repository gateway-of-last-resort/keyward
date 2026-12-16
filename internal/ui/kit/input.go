package kit

import (
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/x/ansi"
)

// InputOffset returns a hint for the first rune a single-line field w cells
// wide shows, starting from the previous offset off: the window moves only when
// the cursor at rune pos would reach a cut edge. InputView draws from the hint
// and corrects it for wide characters, so a screen keeps the hint between
// frames and passes it back.
func InputOffset(off, pos, n, w int) int {
	if n+1 <= w || w < 3 {
		return 0
	}
	maxOff := n + 1 - w
	off = min(max(off, 0), maxOff)
	if off < maxOff && pos > off+w-2 {
		off = min(pos-w+2, maxOff)
	}
	if off > 0 && pos <= off {
		off = max(pos-1, 0)
	}
	return off
}

// InputView draws ti in a window w cells wide, starting near rune off (see
// InputOffset), with "…" where text is cut on either side. textinput scrolls
// on its own only when its Width is set before Update, which a field whose
// window changes with the terminal cannot rely on. It measures grapheme
// clusters, as the terminal does: "⚠️" is two runes and two cells. A password
// shows one echo character per rune, however long and whatever the runes.
func InputView(ti textinput.Model, off, w int) string {
	value := ti.Value()
	if ti.EchoMode == textinput.EchoNone || value == "" {
		return ti.View()
	}
	cl := clusters(value, ti.EchoMode == textinput.EchoPassword, ti.EchoCharacter)
	n := len(cl)
	total := 0
	for _, c := range cl {
		total += c.cells
	}
	// textinput masks a password by the value's width, not its runes, so a
	// password is always drawn here; plain text that fits is left to it.
	if ti.EchoMode != textinput.EchoPassword && (total+1 <= w || w < 3) {
		return ti.View()
	}

	// fits reports whether cl[a:b] fit with the cells around them: "…" on the
	// left when a > 0, and on the right either "…" or the cursor's own cell
	// after the last cluster.
	fits := func(a, b int) bool {
		used := 1
		if a > 0 {
			used++
		}
		for i := a; i < b; i++ {
			used += cl[i].cells
		}
		return used <= w
	}
	pos := clusterAt(cl, ti.Position())
	a := min(clusterAt(cl, max(off, 0)), pos)
	if a > 0 && pos == a {
		a = max(pos-1, 0)
	}
	for a > 0 && fits(a-1, n) {
		a--
	}
	b := a
	for {
		b = a
		for b < n && fits(a, b+1) {
			b++
		}
		if pos < b || b == n || a >= pos {
			break
		}
		a++
	}

	var sb strings.Builder
	if a > 0 {
		sb.WriteString(faintStyle.Render("…"))
	}
	for i := a; i < b; i++ {
		if i == pos && ti.Focused() {
			c := ti.Cursor
			c.SetChar(cl[i].text)
			sb.WriteString(c.View())
			continue
		}
		sb.WriteString(ti.TextStyle.Render(cl[i].text))
	}
	switch {
	case b < n:
		sb.WriteString(faintStyle.Render("…"))
	case pos == n && ti.Focused():
		c := ti.Cursor
		c.SetChar(" ")
		sb.WriteString(c.View())
	default:
		sb.WriteString(" ")
	}
	return sb.String()
}

// cluster is one grapheme cluster of a field's value: its text, the cells it
// takes, and the rune it starts at (textinput counts its cursor in runes).
type cluster struct {
	text  string
	cells int
	rune  int
}

func clusters(value string, masked bool, echo rune) []cluster {
	var out []cluster
	if masked {
		for i := range []rune(value) {
			out = append(out, cluster{text: string(echo), cells: Width(string(echo)), rune: i})
		}
		return out
	}
	r := 0
	for value != "" {
		c, cells := ansi.FirstGraphemeCluster(value, ansi.GraphemeWidth)
		out = append(out, cluster{text: c, cells: cells, rune: r})
		r += utf8.RuneCountInString(c)
		value = value[len(c):]
	}
	return out
}

// clusterAt is the index of the cluster holding rune pos, or len(cl) past the
// last one.
func clusterAt(cl []cluster, pos int) int {
	for i := len(cl) - 1; i >= 0; i-- {
		if cl[i].rune <= pos {
			if i == len(cl)-1 && pos > cl[i].rune && pos >= cl[i].rune+utf8.RuneCountInString(cl[i].text) {
				return len(cl)
			}
			return i
		}
	}
	return 0
}
