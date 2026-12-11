package ui

import (
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
)

// fieldOffset returns the first rune a single-line field w columns wide shows,
// starting from the previous offset off: the window moves only when the cursor
// at rune pos would reach a cut edge, which "…" occupies. The cursor takes a
// column of its own after the last of the n runes.
func fieldOffset(off, pos, n, w int) int {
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

// fieldView draws ti in a window w columns wide from offset off (see
// fieldOffset), with "…" where text is cut. textinput scrolls on its own only
// when its Width is set before Update, which the message area cannot do.
func fieldView(ti textinput.Model, off, w int) string {
	runes := []rune(ti.Value())
	n := len(runes)
	if n+1 <= w || w < 3 {
		return ti.View()
	}
	pos := ti.Position()
	off = fieldOffset(off, pos, n, w)
	end := min(off+w, n+1)

	var sb strings.Builder
	for i := off; i < end; i++ {
		ch := " "
		if i < n {
			ch = string(runes[i])
		}
		switch {
		case i == pos && ti.Focused():
			c := ti.Cursor
			c.SetChar(ch)
			sb.WriteString(c.View())
		case i == off && off > 0, i == end-1 && end < n+1:
			sb.WriteString(dimStyle.Render("…"))
		default:
			sb.WriteString(ti.TextStyle.Render(ch))
		}
	}
	return sb.String()
}
