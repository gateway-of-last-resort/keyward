package kit

import (
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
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
// window changes with the terminal cannot rely on. A password field shows only
// its echo character, however long the value.
func InputView(ti textinput.Model, off, w int) string {
	var runes []rune
	switch ti.EchoMode {
	case textinput.EchoNone:
		return ti.View()
	case textinput.EchoPassword:
		runes = []rune(strings.Repeat(string(ti.EchoCharacter), len([]rune(ti.Value()))))
	default:
		runes = []rune(ti.Value())
	}
	n := len(runes)
	cells := make([]int, n)
	total := 0
	for i, r := range runes {
		cells[i] = Width(string(r))
		total += cells[i]
	}
	if total+1 <= w || w < 3 {
		return ti.View()
	}

	// fits reports whether runes[a:b] fit with the cells around them: "…" on
	// the left when a > 0, and on the right either "…" or the cursor's own
	// cell after the last rune.
	fits := func(a, b int) bool {
		used := 1
		if a > 0 {
			used++
		}
		for i := a; i < b; i++ {
			used += cells[i]
		}
		return used <= w
	}
	pos := min(ti.Position(), n)
	a := min(max(off, 0), pos)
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
		ch := string(runes[i])
		if i == pos && ti.Focused() {
			c := ti.Cursor
			c.SetChar(ch)
			sb.WriteString(c.View())
			continue
		}
		sb.WriteString(ti.TextStyle.Render(ch))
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
