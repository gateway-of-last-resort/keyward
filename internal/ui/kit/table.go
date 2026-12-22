package kit

import (
	"slices"
	"strings"
)

// Column describes one column of a Table.
type Column struct {
	Title string
	// Width is the column's width in cells; 0 makes it flexible: flexible
	// columns share what the fixed ones leave.
	Width int
	// Min is the least a flexible column gets before columns are dropped.
	Min int
	// Drop is 0 for a column that always shows. Otherwise, when a row does not
	// fit, columns go one at a time, the highest Drop first.
	Drop int
}

// Cell is the content of one table cell.
type Cell struct {
	Text    string              // plain text, cut to the column
	Style   func(string) string // applied after cutting; nil leaves the text plain
	CutHead bool                // cut the head rather than the tail (paths)
	Raw     string              // already rendered content that fits the column; used when set
}

// Table lays columns out across a row: which show and how wide each is.
// Build it with NewTable for the row's width, then draw the header and rows.
type Table struct {
	cols   []Column
	widths []int // -1 for a dropped column
}

// colGap is the space between columns.
const colGap = 2

// NewTable lays cols out for rows width cells wide, the row gutter excluded.
// Columns are dropped by Drop until the rest fit.
func NewTable(width int, cols ...Column) Table {
	t := Table{cols: cols, widths: make([]int, len(cols))}
	shown := make([]bool, len(cols))
	for i := range shown {
		shown[i] = true
	}
	need := func() (fixed, flex, gaps int) {
		n := 0
		for i, c := range cols {
			if !shown[i] {
				continue
			}
			n++
			if c.Width > 0 {
				fixed += c.Width
			} else {
				flex += max(c.Min, 1)
			}
		}
		return fixed, flex, max(n-1, 0) * colGap
	}
	for {
		fixed, flex, gaps := need()
		if fixed+flex+gaps <= width {
			break
		}
		drop := -1
		for i, c := range cols {
			if shown[i] && c.Drop > 0 && (drop < 0 || c.Drop > cols[drop].Drop) {
				drop = i
			}
		}
		if drop < 0 {
			break
		}
		shown[drop] = false
	}
	fixed, _, gaps := need()
	var flexCols []int
	for i, c := range cols {
		switch {
		case !shown[i]:
			t.widths[i] = -1
		case c.Width > 0:
			t.widths[i] = c.Width
		default:
			flexCols = append(flexCols, i)
		}
	}
	if len(flexCols) > 0 {
		room := max(width-fixed-gaps, 0)
		share := room / len(flexCols)
		for k, i := range flexCols {
			w := share
			if k == len(flexCols)-1 {
				w = room - share*(len(flexCols)-1)
			}
			t.widths[i] = max(w, max(cols[i].Min, 1))
		}
	}
	return t
}

// Shown reports whether column i fits.
func (t Table) Shown(i int) bool { return t.widths[i] >= 0 }

// ColWidth is column i's width, -1 when it is dropped.
func (t Table) ColWidth(i int) int { return t.widths[i] }

// Header is the column titles and a rule under them, each line with the two
// cell gutter rows have.
func (t Table) Header(width int) []string {
	cells := make([]Cell, len(t.cols))
	for i, c := range t.cols {
		cells[i] = Cell{Text: c.Title}
	}
	return []string{"  " + labelStyle.Render(t.Row(cells...)), Rule(width)}
}

// Row draws one row body, without the gutter: give it to Row (the list kind)
// to add the gutter and the selection.
func (t Table) Row(cells ...Cell) string {
	var parts []string
	for i, w := range t.widths {
		if w < 0 {
			continue
		}
		var c Cell
		if i < len(cells) {
			c = cells[i]
		}
		parts = append(parts, c.render(w, i == t.lastShown()))
	}
	return strings.Join(parts, strings.Repeat(" ", colGap))
}

func (t Table) lastShown() int {
	for i := len(t.widths) - 1; i >= 0; i-- {
		if t.widths[i] >= 0 {
			return i
		}
	}
	return -1
}

// render fits the cell to w cells. The last column is not padded, so a row
// does not end in spaces the selection fill would have to cover twice.
func (c Cell) render(w int, last bool) string {
	if c.Raw != "" {
		if last {
			return c.Raw
		}
		return PadStyled(c.Raw, w)
	}
	text := StripControl(c.Text)
	if c.CutHead {
		text = FitLeft(text, w)
	} else {
		text = FitRight(text, w)
	}
	pad := ""
	if !last {
		pad = strings.Repeat(" ", max(w-Width(text), 0))
	}
	if c.Style != nil {
		text = c.Style(text)
	}
	return text + pad
}

// Columns returns the indexes of the columns that show, for a screen that
// builds its cells from them.
func (t Table) Columns() []int {
	var out []int
	for i := range t.widths {
		if t.widths[i] >= 0 {
			out = append(out, i)
		}
	}
	return slices.Clip(out)
}
