package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
)

// keyListModel renders the main key list screen.
type keyListModel struct {
	width, height int
	offset        int // first visible row; see scrollOffset
	items         []keyListItem
	cursor        int
	searching     bool
	query         string
	sshDir        string
	importing     bool
	importPath    string
	// The inputs behind query and importPath while they are being typed.
	searchInput textinput.Model
	importInput textinput.Model
	searchOff   int
	importOff   int
}

type keyListItem struct {
	key      keys.Key
	severity audit.Severity
}

func newKeyListModel(ks []keys.Key, results []audit.AuditResult, sshDir string) keyListModel {
	worst := map[string]audit.Severity{}
	for _, r := range results {
		cur := worst[r.KeyPath]
		switch {
		case r.Severity == audit.Critical:
			worst[r.KeyPath] = audit.Critical
		case r.Severity == audit.Warning && cur != audit.Critical:
			worst[r.KeyPath] = audit.Warning
		case r.Severity == audit.Info && cur == "":
			worst[r.KeyPath] = audit.Info
		}
	}
	items := make([]keyListItem, len(ks))
	for i, k := range ks {
		// Match on the key's identity (public path for a public-only key), since the
		// audit records findings under the public path when there is no private key.
		items[i] = keyListItem{key: k, severity: worst[k.IdentityPath()]}
	}
	search := textinput.New()
	search.Prompt = ""
	search.CharLimit = 128
	imp := textinput.New()
	imp.Prompt = ""
	imp.CharLimit = 512
	return keyListModel{items: items, sshDir: sshDir, searchInput: search, importInput: imp}
}

// --- column widths ---

const (
	colName = 52
	colAlgo = 14
	colBits = 8
	colStat = 12
)

// nameWidth is the Name column: colName, or what is left of a narrower window
// after the gutter, the other columns and the gaps between them.
func (m keyListModel) nameWidth() int {
	return max(min(colName, m.width-(2+2+colAlgo+2+colBits+2+colStat)), 8)
}

func (m keyListModel) update(msg tea.Msg) (keyListModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if m.importing {
			return m.updateImport(msg)
		}
		if m.searching {
			return m.updateSearch(msg)
		}
		return m.updateNav(msg)
	}
	return m, nil
}

func (m keyListModel) updateNav(msg tea.KeyMsg) (keyListModel, tea.Cmd) {
	visible := m.visible()
	switch msg.String() {
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < len(visible)-1 {
			m.cursor++
		}
	case "enter":
		if len(visible) > 0 {
			return m, navigateDetail(visible[m.cursor].originalIdx)
		}
	case "/":
		m.searching = true
		m.searchInput.SetValue(m.query)
		m.searchInput.CursorEnd()
		m.searchInput.Focus()
		m.searchOff = 0
		m.cursor = 0
	case "i":
		m.importing = true
		m.importPath = ""
		m.importInput.SetValue("")
		m.importInput.Focus()
		m.importOff = 0
	case "q":
		return m, func() tea.Msg { return quitMsg{} }
	case "esc":
		if m.query != "" {
			m.query = ""
			m.cursor = 0
		}
	}
	return m, nil
}

func (m keyListModel) updateSearch(msg tea.KeyMsg) (keyListModel, tea.Cmd) {
	switch msg.String() {
	case "enter":
		m.searching = false
		m.searchInput.Blur()
		return m, nil
	case "esc":
		m.searching = false
		m.searchInput.Blur()
		m.query = ""
		m.cursor = 0
		return m, nil
	}
	var cmd tea.Cmd
	m.searchInput.Focus()
	m.searchInput, cmd = m.searchInput.Update(msg)
	m.searchOff = fieldOffset(m.searchOff, m.searchInput.Position(), len([]rune(m.searchInput.Value())), m.searchWidth())
	if q := m.searchInput.Value(); q != m.query {
		m.query = q
		m.cursor = 0
	}
	return m, cmd
}

// updateImport handles the inline "import a key" path prompt (opened with 'i').
func (m keyListModel) updateImport(msg tea.KeyMsg) (keyListModel, tea.Cmd) {
	switch msg.String() {
	case "enter":
		path := strings.TrimSpace(m.importPath)
		m.importing = false
		m.importPath = ""
		m.importInput.Blur()
		if path == "" {
			return m, nil
		}
		return m, importKeyCmd(m.sshDir, path)
	case "esc":
		m.importing = false
		m.importPath = ""
		m.importInput.Blur()
		return m, nil
	}
	var cmd tea.Cmd
	m.importInput.Focus()
	m.importInput, cmd = m.importInput.Update(msg)
	m.importOff = fieldOffset(m.importOff, m.importInput.Position(), len([]rune(m.importInput.Value())), m.importWidth())
	m.importPath = m.importInput.Value()
	return m, cmd
}

type visibleItem struct {
	keyListItem
	originalIdx int
}

// listRows is the number of key rows that fit: height minus header (2) minus
// the scroll indicator (1).
func (m keyListModel) listRows() int { return max(m.height-3, 1) }

// inputLine is the search or import field, or the note about a filter that is
// in effect. The root model shows it at the bottom, above the key hints.
func (m keyListModel) inputLine() string {
	switch {
	case m.importing:
		return labelStyle.Render("import key:") + " " + fieldView(m.importInput, m.importOff, m.importWidth()) +
			dimStyle.Render("   (path to a private key · enter · esc)")
	case m.searching:
		return labelStyle.Render("/") + " " + fieldView(m.searchInput, m.searchOff, m.searchWidth())
	case m.query != "":
		return filterNote(m.query, m.width)
	}
	return ""
}

// importWidth and searchWidth are the field windows: what the message area
// leaves after the gutter, the label and, for import, the hint.
func (m keyListModel) importWidth() int { return max(m.width-57, 20) }
func (m keyListModel) searchWidth() int { return max(m.width-5, 20) }

// filterNote is the line that shows a filter in effect, with the head of the
// query cut so the line fits a message area width wide.
func filterNote(query string, width int) string {
	const hint = "   (/ to edit · esc clear)"
	room := width - 1 - len("filter: ") - len([]rune(hint))
	return dimStyle.Render("filter: " + fitLeft(query, max(room, 8)) + hint)
}

// syncScroll stores the scroll window for the current cursor.
func (m keyListModel) syncScroll() keyListModel {
	m.offset = scrollOffset(m.offset, m.cursor, m.listRows(), len(m.visible()))
	return m
}

func (m keyListModel) visible() []visibleItem {
	q := strings.ToLower(m.query)
	var out []visibleItem
	for i, item := range m.items {
		if q == "" ||
			strings.Contains(strings.ToLower(item.key.IdentityPath()), q) ||
			strings.Contains(strings.ToLower(item.key.Comment), q) ||
			strings.Contains(strings.ToLower(item.key.Algorithm), q) {
			out = append(out, visibleItem{item, i})
		}
	}
	return out
}

func (m keyListModel) view() string {
	visible := m.visible()

	// table header
	hdr := fmt.Sprintf("  %-*s  %-*s  %-*s  %s",
		m.nameWidth(), "Name",
		colAlgo, "Algorithm",
		colBits, "Bits",
		"Status",
	)
	header := sectionHeaderStyle.PaddingLeft(0).Width(m.width).Render(hdr)

	maxRows := m.listRows()
	start := scrollOffset(m.offset, m.cursor, maxRows, len(visible))
	end := start + maxRows
	if end > len(visible) {
		end = len(visible)
	}

	var rows strings.Builder
	for i := start; i < end; i++ {
		rows.WriteString(m.renderRow(visible[i], i == m.cursor) + "\n")
	}
	if len(visible) == 0 {
		rows.WriteString(dimStyle.Render("  no keys found") + "\n")
	}

	// scroll indicator
	scrollHint := ""
	if len(visible) > maxRows {
		scrollHint = dimStyle.Render(fmt.Sprintf("  %d–%d of %d", start+1, end, len(visible)))
	}

	return header + "\n" + rows.String() + scrollHint
}

func (m keyListModel) renderRow(item visibleItem, selected bool) string {
	// IdentityPath falls back to the public path so the row is never nameless.

	name := fitLeft(safeDisplay(item.key.IdentityPath()), m.nameWidth())
	algo := pad(item.key.Algorithm, colAlgo)
	bits := pad("-", colBits)
	if item.key.BitSize > 0 {
		bits = pad(fmt.Sprintf("%d", item.key.BitSize), colBits)
	}

	var statusStr string
	if badge, ok := severityBadge[item.severity]; ok {
		icon := map[audit.Severity]string{
			audit.Critical: "✗",
			audit.Warning:  "⚠",
			audit.Info:     "i",
		}[item.severity]
		statusStr = badge.Render(padBadgeLabel(icon + " " + string(item.severity)))
	} else {
		statusStr = okBadgeStyle.Render(padBadgeLabel("✓ OK"))
	}

	body := fmt.Sprintf("%-*s  %-*s  %-*s  %s",
		m.nameWidth(), name,
		colAlgo, algo,
		colBits, bits,
		statusStr,
	)

	if selected {
		return selectedRow(body)
	}
	return "  " + body
}

// fitLeft shortens s to n runes, prefixing with "…" if truncated.
func fitLeft(s string, n int) string {
	if n <= 1 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return "…" + string(runes[len(runes)-(n-1):])
}

// safeDisplay strips control characters from a string that came straight off
// disk, so it can be rendered without corrupting the screen.
//
// Config tokens keep their raw line byte-for-byte so the file round-trips
// exactly, which means a CRLF file carries a trailing '\r'. Printing that resets
// the cursor to column 0 and overwrites the row already drawn there, and since
// the panes are joined line by line, the damage spills into the neighbouring
// pane. An escape sequence in a key comment or file name would be worse (OSC 52
// rewrites the clipboard), so the whole control range goes, C1 included. Tabs
// become one space rather than vanishing, so words in a comment do not glue
// together.
func safeDisplay(s string) string {
	isControl := func(r rune) bool { return r < 0x20 || (r >= 0x7f && r <= 0x9f) }
	if !strings.ContainsFunc(s, isControl) {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case isControl(r):
			return -1
		}
		return r
	}, s)
}

// fitRight shortens s to n runes, appending "…" if truncated (keeps the head).
func fitRight(s string, n int) string {
	if n <= 1 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n-1]) + "…"
}

// pad right-pads s to width w.
func pad(s string, w int) string {
	runes := []rune(s)
	if len(runes) >= w {
		return string(runes[:w])
	}
	return s + strings.Repeat(" ", w-len(runes))
}
