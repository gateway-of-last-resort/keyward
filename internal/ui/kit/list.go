package kit

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
)

// List is the cursor and the scroll window over a list of n items. The screen
// keeps the items; List knows how many there are and how many rows show. The
// zero value is an empty list.
type List struct {
	cursor, offset, n, rows int
}

// NewList returns a list of n items with the cursor on the first.
func NewList(n int) List { return List{n: max(n, 0), rows: 1} }

// Cursor is the selected item's index (0 for an empty list).
func (l List) Cursor() int { return l.cursor }

// Len is the number of items.
func (l List) Len() int { return l.n }

// Rows is how many items show at once.
func (l List) Rows() int { return l.rows }

// SetLen changes the item count, keeping the cursor on an item.
func (l List) SetLen(n int) List {
	l.n = max(n, 0)
	return l.Select(l.cursor)
}

// SetRows changes how many items show, keeping the cursor in view.
func (l List) SetRows(rows int) List {
	l.rows = max(rows, 1)
	return l.scroll()
}

// Select moves the cursor to item i (clamped to the list).
func (l List) Select(i int) List {
	l.cursor = max(min(i, l.n-1), 0)
	return l.scroll()
}

// scroll moves the window only when the cursor would leave it, so moving back
// up a long list walks the cursor up the screen instead of scrolling with it.
func (l List) scroll() List {
	if l.cursor < l.offset {
		l.offset = l.cursor
	}
	if l.cursor >= l.offset+l.rows {
		l.offset = l.cursor - l.rows + 1
	}
	l.offset = max(0, min(l.offset, l.n-l.rows))
	return l
}

// Update moves the cursor for the list keys: ↑/↓ and k/j by one, g/G and
// home/end to the ends, pgup/pgdn by a page. It never wraps around. ok is
// false for any other key, which the screen then handles itself.
func (l List) Update(msg tea.KeyMsg) (List, bool) {
	switch {
	case KeyUp.Is(msg):
		return l.Select(l.cursor - 1), true
	case KeyDown.Is(msg):
		return l.Select(l.cursor + 1), true
	case KeyTop.Is(msg):
		return l.Select(0), true
	case KeyBottom.Is(msg):
		return l.Select(l.n - 1), true
	case KeyPageUp.Is(msg):
		return l.Select(l.cursor - l.rows), true
	case KeyPageDown.Is(msg):
		return l.Select(l.cursor + l.rows), true
	}
	return l, false
}

// Window is the range of items that show: items[start:end].
func (l List) Window() (start, end int) {
	return l.offset, min(l.offset+l.rows, l.n)
}

// Indicator says which items show, "1–11 of 43", or "" when all of them do.
func (l List) Indicator() string {
	start, end := l.Window()
	return Indicator(start, end, l.n)
}

// Footer is what goes under the list: see the Footer function.
func (l List) Footer() []string { return Footer(l.Indicator()) }

// Indicator says which of total items or lines show, items[start:end], as
// "1–11 of 43", or "" when all of them do. Every list and scrolled view uses
// this one form; the keys that scroll belong in the hints, not here.
func Indicator(start, end, total int) string {
	if start <= 0 && end >= total {
		return ""
	}
	return fmt.Sprintf("%d–%d of %d", start+1, end, total)
}

// ListRows is how many of height lines a list of n items gets for its rows:
// all of them when every item fits, else two fewer, for the Footer.
func ListRows(n, height int) int {
	if n <= height {
		return height
	}
	return max(height-2, 1)
}

// Footer is what goes under a list or a scrolled view: nothing when
// everything shows, else an empty line and the indicator, in line with the
// row text.
func Footer(indicator string) []string {
	if indicator == "" {
		return nil
	}
	return []string{"", Gutter(false) + Faint(indicator)}
}

// ListKeys are the movement keys every list has, for the ? help.
func ListKeys() []key.Binding {
	return []key.Binding{KeyMove.Bind("move"), KeyEnds.Bind("first / last"), KeyPage.Bind("page")}
}

// Row draws one list row width cells wide. The selected row gets the accent
// bar and the selection fill across the whole row; the others get a blank
// gutter of the same width, so the columns line up. body may hold styled
// cells (a badge, faint text): the fill carries on after each of them.
func Row(body string, width int, selected bool) string {
	if !selected {
		return "  " + body
	}
	return accentStyle.Render("▎") + selStyle.Render(keepFill(PadStyled(" "+body, width-1)))
}

// sgrReset is the sequence that ends a styled span; it also ends the fill
// the row's style set around it.
const sgrReset = "\x1b[0m"

// keepFill restarts the selection style after every reset inside s, so a
// styled cell does not leave the rest of the row without the fill.
func keepFill(s string) string {
	open, _, ok := strings.Cut(selStyle.Render("\x00"), "\x00")
	if !ok || open == "" {
		return s
	}
	return strings.ReplaceAll(s, sgrReset, sgrReset+open)
}

// Gutter is the two-cell left gutter of a form or menu row: the accent bar
// when it has the focus, blanks otherwise.
func Gutter(focused bool) string {
	if focused {
		return accentStyle.Render("▎") + " "
	}
	return "  "
}

// Empty is the line an empty list shows instead of rows: what is missing and,
// when there is one, the key that adds something.
func Empty(text string) string { return "  " + Faint(text) }
