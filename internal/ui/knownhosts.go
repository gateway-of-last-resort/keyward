package ui

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/knownhosts"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// knownHostsModel is the Known Hosts tab: the entries and, on a wide
// terminal, the selected entry's details.
type knownHostsModel struct {
	width, height int
	entries       []knownhosts.Entry
	list          kit.List
	filter        kit.Filter
	// The selection from before the filter: one that matches nothing leaves no
	// selection to keep.
	unfiltered   []knownhosts.Entry
	unfilteredAt int
	pane         *khPane
	sshDir       string
	path         string
	readErr      error
	clip         app.ClipboardKind
}

func newKnownHostsModel(entries []knownhosts.Entry, sshDir, path string) knownHostsModel {
	return knownHostsModel{
		entries: entries,
		list:    kit.NewList(len(entries)),
		filter:  kit.NewFilter("host name or address"),
		pane:    &khPane{},
		sshDir:  sshDir,
		path:    path,
	}
}

// forgetHostCmd removes entry e from the known_hosts file.
func forgetHostCmd(path string, e knownhosts.Entry) tea.Cmd {
	host := khHostLabel(e)
	return func() tea.Msg {
		err := app.ForgetHost(path, e)
		if errors.Is(err, knownhosts.ErrEntryChanged) {
			return khForgotMsg{host: host, err: err}
		}
		if err != nil {
			return errMsg{err}
		}
		return khForgotMsg{host: host}
	}
}

func khForgetQuestion(e knownhosts.Entry) string {
	return fmt.Sprintf("forget %s?", khHostLabel(e))
}

func khCopyCmd(e knownhosts.Entry) tea.Cmd {
	return func() tea.Msg { return copyMsg{text: e.Fingerprint, what: "fingerprint"} }
}

// khHostLabel returns a short display label for an entry's host field.
func khHostLabel(e knownhosts.Entry) string {
	if e.Hashed {
		return "(hashed host)"
	}
	if len(e.Hosts) == 0 {
		return "(unknown)"
	}
	if len(e.Hosts) == 1 {
		return kit.StripControl(e.Hosts[0])
	}
	return fmt.Sprintf("%s +%d", kit.StripControl(e.Hosts[0]), len(e.Hosts)-1)
}

func khEntryID(e knownhosts.Entry) string { return e.Raw }

// ── state ────────────────────────────────────────────────────────────────────

// visible are the entries the filter lets through. A hashed entry has no name
// to match, only its label.
func (m knownHostsModel) visible() []knownhosts.Entry {
	q := strings.ToLower(m.filter.Query())
	if q == "" {
		return m.entries
	}
	var out []knownhosts.Entry
	for _, e := range m.entries {
		hosts := khHostLabel(e)
		if !e.Hashed {
			hosts = strings.Join(e.Hosts, ",")
		}
		if strings.Contains(strings.ToLower(hosts), q) {
			out = append(out, e)
		}
	}
	return out
}

func (m knownHostsModel) selected() (knownhosts.Entry, bool) {
	v := m.visible()
	if c := m.list.Cursor(); c < len(v) {
		return v[c], true
	}
	return knownhosts.Entry{}, false
}

// layout gives the list the rows left under the table header and above the
// footer.
func (m knownHostsModel) layout() knownHostsModel {
	m.list = m.list.SetRows(kit.ListRows(m.list.Len(), m.height-2))
	return m
}

// show brings the list up to date after the entries or the filter changed from
// prev, keeping the selected entry.
func (m knownHostsModel) show(prev []knownhosts.Entry) knownHostsModel {
	next, from := m.visible(), m.list.Cursor()
	if len(prev) == 0 {
		prev, from = m.unfiltered, m.unfilteredAt
	}
	at := keepSelection(prev, next, from, khEntryID)
	m.list = m.list.SetLen(len(next)).Select(at)
	return m.layout()
}

// ── keys ─────────────────────────────────────────────────────────────────────

func (m knownHostsModel) update(msg tea.Msg) (knownHostsModel, tea.Cmd) {
	press, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	if m.filter.Typing() {
		prev := m.visible()
		m.filter, _ = m.filter.Update(press, m.width-1)
		return m.show(prev), nil
	}
	if l, ok := m.list.Update(press); ok {
		m.list = l
		return m, nil
	}
	switch {
	case kit.KeyFilter.Is(press) && len(m.entries) > 0:
		if m.filter.Query() == "" {
			m.unfiltered, m.unfilteredAt = m.visible(), m.list.Cursor()
		}
		m.filter = m.filter.Open()
		return m, nil
	case kit.KeyBack.Is(press):
		prev := m.visible()
		m.filter = m.filter.Clear()
		return m.show(prev), nil
	}

	e, ok := m.selected()
	if !ok {
		return m, nil
	}
	switch {
	case kit.KeyOpen.Is(press):
		return m, pushLayer(khEntryModel{entry: e, path: m.path, clip: m.clip})
	case kit.KeyCopy.Is(press):
		return m, khCopyCmd(e)
	case kit.KeyDelete.Is(press):
		return m, askConfirm(khForgetQuestion(e), "forget", runBusy("forgetting "+khHostLabel(e), forgetHostCmd(m.path, e)))
	}
	return m, nil
}

// ── view ─────────────────────────────────────────────────────────────────────

func (m knownHostsModel) view() string {
	switch {
	case m.readErr != nil:
		return kit.Empty("known_hosts cannot be read")
	case len(m.entries) == 0:
		return kit.Empty("no known_hosts entries · ssh adds one on the first connection")
	case m.list.Len() == 0:
		return strings.Join(append(m.tableLines(m.width), kit.Empty("no hosts match the filter · esc clears it")), "\n")
	}
	if !kit.WantsSplit(m.width) {
		return strings.Join(m.tableLines(m.width), "\n")
	}
	listW, detailsW := kit.SplitWidths(m.width)
	var details []string
	if e, ok := m.selected(); ok {
		details = m.pane.of(e, detailsW).lines(0, m.height)
	}
	return strings.Join(kit.Split(m.tableLines(listW), details, listW), "\n")
}

const (
	khHostMin   = 16
	khTypeMax   = 24
	khMarkWidth = 7  // "revoked"
	khFPWidth   = 50 // "SHA256:" and 43 base64 characters
	khLineWidth = 4
)

// khColumns is the known_hosts table, with which of the optional columns it
// has.
type khColumns struct {
	table        kit.Table
	marker, line bool
}

// columns lays the table out for a list width cells wide. The fingerprint is
// whole when the host column still keeps khHostMin, and the line number joins
// it when there is room for that too; otherwise host and fingerprint share
// what is left.
func (m knownHostsModel) columns(width int) khColumns {
	typeW, hostWant, c := len("Type"), len("Host"), khColumns{}
	for _, e := range m.entries {
		typeW = max(typeW, kit.Width(e.KeyType))
		hostWant = max(hostWant, kit.Width(khHostLabel(e)))
		c.marker = c.marker || e.Marker != ""
	}
	typeW = min(typeW, khTypeMax)

	avail := width - 2 - kit.RightMargin
	rest := avail - typeW - 4 // what host and fingerprint share, two gaps off
	if c.marker {
		rest -= khMarkWidth + 2
	}
	var hostW, fpW int
	if rest-khFPWidth >= khHostMin {
		hostW, fpW = rest-khFPWidth, khFPWidth
		if hostW-khLineWidth-2 >= khHostMin {
			hostW -= khLineWidth + 2
			c.line = true
		}
	} else {
		hostW = max(khHostMin, min(hostWant, rest/2))
		fpW = max(rest-hostW, len("Fingerprint"))
	}

	cols := []kit.Column{{Title: "Host", Width: hostW}, {Title: "Type", Width: typeW}}
	if c.marker {
		cols = append(cols, kit.Column{Width: khMarkWidth})
	}
	cols = append(cols, kit.Column{Title: "Fingerprint", Width: fpW})
	if c.line {
		cols = append(cols, kit.Column{Title: "Line", Width: khLineWidth})
	}
	c.table = kit.NewTable(avail, cols...)
	return c
}

func (c khColumns) row(e knownhosts.Entry, selected bool) string {
	cells := []kit.Cell{{Text: khHostLabel(e)}, {Text: e.KeyType}}
	if c.marker {
		var mark kit.Cell
		switch e.Marker {
		case "revoked":
			mark = kit.Cell{Text: "revoked", Style: func(s string) string { return kit.Toned(kit.ToneDanger, s) }}
		case "cert-authority":
			mark = kit.Cell{Text: "CA", Style: func(s string) string { return kit.Toned(kit.ToneInfo, s) }}
		}
		cells = append(cells, mark)
	}
	cells = append(cells, kit.Cell{Text: e.Fingerprint})
	if c.line {
		cells = append(cells, kit.Cell{Text: strconv.Itoa(e.LineNum), Style: faintUnless(selected)})
	}
	return c.table.Row(cells...)
}

func (m knownHostsModel) tableLines(width int) []string {
	c := m.columns(width)
	visible := m.visible()
	lines := c.table.Header(width)
	start, end := m.list.Window()
	for i := start; i < min(end, len(visible)); i++ {
		selected := i == m.list.Cursor()
		lines = append(lines, kit.Row(c.row(visible[i], selected), width-kit.RightMargin, selected))
	}
	return append(lines, m.list.Footer()...)
}

const khLabelWidth = len("Fingerprint")

// khDetails is everything about an entry, wrapped to one width, for the side
// pane and the details layer. Wrapping a huge entry is slow, so it is done once
// per entry and width, and only the lines on screen are styled.
type khDetails struct {
	width int
	title string
	rows  []detailLine
}

func wrapKhDetails(e knownhosts.Entry, width int) khDetails {
	hosts := []string{"hashed, the name cannot be read back"}
	if !e.Hashed {
		hosts = hosts[:0]
		for _, h := range e.Hosts {
			hosts = append(hosts, kit.StripControl(h))
		}
	}
	marker := ""
	if e.Marker != "" {
		marker = "@" + e.Marker
	}
	d := khDetails{width: width, title: khHostLabel(e)}
	add := func(label string, values ...string) {
		d.rows = append(d.rows, wrapDetail(width, khLabelWidth, label, values...)...)
	}
	add("Hosts", hosts...)
	add("Type", kit.StripControl(e.KeyType))
	add("Fingerprint", e.Fingerprint)
	add("Marker", kit.None(kit.StripControl(marker)))
	add("Comment", kit.Dash(kit.StripControl(e.Comment)))
	add("Line", strconv.Itoa(e.LineNum))
	return d
}

// size is the number of lines: the heading, a blank one and the rows.
func (d khDetails) size() int { return 2 + len(d.rows) }

// lines draws the lines from start up to end.
func (d khDetails) lines(start, end int) []string {
	var out []string
	for i := max(start, 0); i < min(end, d.size()); i++ {
		switch i {
		case 0:
			out = append(out, kit.Section(d.title, d.width))
		case 1:
			out = append(out, "")
		default:
			out = append(out, d.rows[i-2].render(khLabelWidth))
		}
	}
	return out
}

// khPane keeps the side pane's wrapped lines from one frame to the next.
type khPane struct {
	raw     string
	line    int
	details khDetails
}

func (p *khPane) of(e knownhosts.Entry, width int) khDetails {
	if p.details.width != width || p.line != e.LineNum || p.raw != e.Raw {
		*p = khPane{raw: e.Raw, line: e.LineNum, details: wrapKhDetails(e, width)}
	}
	return p.details
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m knownHostsModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	return m.layout()
}

func (m knownHostsModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	next, cmd := m.update(msg)
	return next, cmd
}

func (m knownHostsModel) actions() []key.Binding {
	var out []key.Binding
	if _, ok := m.selected(); ok {
		out = append(out, kit.KeyOpen.Bind("details"))
	}
	if len(m.entries) > 0 {
		out = append(out, kit.KeyFilter.Bind("filter"))
	}
	if _, ok := m.selected(); ok {
		if m.clip != app.ClipboardNone {
			out = append(out, kit.KeyCopy.Bind("copy fingerprint"))
		}
		out = append(out, kit.KeyDelete.Bind("forget"))
	}
	if m.filter.Query() != "" {
		out = append(out, kit.KeyBack.Bind("clear filter"))
	}
	return out
}

func (m knownHostsModel) bindings() []key.Binding {
	if m.filter.Typing() {
		return m.filter.Keys()
	}
	return withMove(m.list, m.actions())
}

func (m knownHostsModel) helpBindings() []key.Binding {
	return append(kit.ListKeys(), m.actions()...)
}

func (m knownHostsModel) capturing() bool { return m.filter.Typing() }

func (m knownHostsModel) inputLine(w int) string { return m.filter.Line(w) }

func (m knownHostsModel) summary() string {
	if m.filter.Query() != "" {
		return fmt.Sprintf("%d of %d entries", m.list.Len(), len(m.entries))
	}
	return countNoun(len(m.entries), "entry", "entries")
}

func (m knownHostsModel) refresh(d *appData) screen {
	prev := m.visible()
	m.entries, m.readErr, m.clip = d.knownHosts, d.knownHostsErr, d.clip
	m.sshDir, m.path = d.sshDir, app.KnownHostsPath(d.sshDir)
	return m.show(prev)
}

// ── entry details ────────────────────────────────────────────────────────────

// khEntryModel is the details of one entry over the whole body.
type khEntryModel struct {
	width, height int
	entry         knownhosts.Entry
	path          string
	clip          app.ClipboardKind
	scroll        int
	details       khDetails // wrapped by setSize, and again when the entry moves
}

// rows is how many detail lines show above the footer.
func (m khEntryModel) rows() int { return kit.ListRows(m.details.size(), m.height) }

func (m khEntryModel) scrollTo(n int) khEntryModel {
	m.scroll = max(0, min(n, m.details.size()-m.rows()))
	return m
}

func (m khEntryModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	press, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	switch {
	case kit.KeyBack.Is(press):
		return m, popLayer()
	case kit.KeyUp.Is(press):
		return m.scrollTo(m.scroll - 1), nil
	case kit.KeyDown.Is(press):
		return m.scrollTo(m.scroll + 1), nil
	case kit.KeyTop.Is(press):
		return m.scrollTo(0), nil
	case kit.KeyBottom.Is(press):
		return m.scrollTo(m.details.size()), nil
	case kit.KeyPageUp.Is(press):
		return m.scrollTo(m.scroll - m.rows()), nil
	case kit.KeyPageDown.Is(press):
		return m.scrollTo(m.scroll + m.rows()), nil
	case kit.KeyCopy.Is(press):
		return m, khCopyCmd(m.entry)
	case kit.KeyDelete.Is(press):
		return m, askConfirm(khForgetQuestion(m.entry), "forget",
			tea.Sequence(popLayer(), runBusy("forgetting "+khHostLabel(m.entry), forgetHostCmd(m.path, m.entry))))
	}
	return m, nil
}

func (m khEntryModel) view() string {
	size, rows := m.details.size(), m.rows()
	if size <= rows {
		return strings.Join(m.details.lines(0, size), "\n")
	}
	start := max(0, min(m.scroll, size-rows))
	shown := m.details.lines(start, start+rows)
	shown = append(shown, kit.Footer(kit.Indicator(start, start+rows, size))...)
	return strings.Join(shown, "\n")
}

func (m khEntryModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	if m.details.width != w {
		m.details = wrapKhDetails(m.entry, w)
	}
	return m.scrollTo(m.scroll)
}

func (m khEntryModel) bindings() []key.Binding {
	var out []key.Binding
	if m.clip != app.ClipboardNone {
		out = append(out, kit.KeyCopy.Bind("copy fingerprint"))
	}
	out = append(out, kit.KeyDelete.Bind("forget"), kit.KeyBack.Bind("back"))
	if m.details.size() > m.height {
		out = append(out, kit.KeyMove.Bind("scroll"))
	}
	return out
}

func (m khEntryModel) capturing() bool { return false }

func (m khEntryModel) inputLine(int) string { return "" }

func (m khEntryModel) summary() string { return "" }

// refresh follows the entry to the line it is on now; one that is gone stays
// as it was, and forgetting it reports the change.
func (m khEntryModel) refresh(d *appData) screen {
	m.path, m.clip = app.KnownHostsPath(d.sshDir), d.clip
	line, found := m.entry.LineNum, false
	for _, e := range d.knownHosts {
		if e.Raw == m.entry.Raw && (!found || e.LineNum == m.entry.LineNum) {
			m.entry, found = e, true
		}
	}
	// A layer being pushed is refreshed before it has a width to wrap to.
	if m.width > 0 && m.entry.LineNum != line {
		m.details = wrapKhDetails(m.entry, m.width)
	}
	return m.scrollTo(m.scroll)
}
