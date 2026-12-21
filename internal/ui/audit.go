package ui

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// auditModel is the Audit tab: the grade, the findings and, on a wide
// terminal, the selected finding's details.
type auditModel struct {
	width, height int
	report        audit.AuditReport
	items         []audit.AuditResult // the report's findings, most severe first
	list          kit.List
	filter        kit.Filter
	// The selection from before the filter: one that matches nothing leaves no
	// selection to keep.
	unfiltered   []audit.AuditResult
	unfilteredAt int

	sshDir string
	keys   []keys.Key
	clip   app.ClipboardKind
}

func newAuditModel(report audit.AuditReport) auditModel {
	items := bySeverity(report.Results)
	return auditModel{
		report: report,
		items:  items,
		list:   kit.NewList(len(items)),
		filter: kit.NewFilter("severity, file or finding"),
	}
}

var severityOrder = map[audit.Severity]int{audit.Critical: 0, audit.Warning: 1, audit.Info: 2}

// bySeverity returns the findings most severe first, otherwise in the order
// the checks produced them.
func bySeverity(results []audit.AuditResult) []audit.AuditResult {
	out := slices.Clone(results)
	slices.SortStableFunc(out, func(a, b audit.AuditResult) int {
		return cmp.Compare(severityOrder[a.Severity], severityOrder[b.Severity])
	})
	return out
}

func auditTone(s audit.Severity) kit.Tone {
	switch s {
	case audit.Critical:
		return kit.ToneDanger
	case audit.Warning:
		return kit.ToneWarning
	}
	return kit.ToneInfo
}

// findingName is the short label of the file a finding is about, with the line
// of a config finding, or "-" for one that is about no file (a missing
// ssh-agent).
func findingName(r audit.AuditResult) string {
	if r.KeyPath == "" {
		return kit.Dash("")
	}
	return kit.StripControl(filepath.Base(r.KeyPath)) + lineSuffix(r)
}

// findingPath is the whole path findingName shortens.
func findingPath(r audit.AuditResult) string {
	return kit.Dash(kit.DisplayPath(kit.StripControl(r.KeyPath)) + lineSuffix(r))
}

func lineSuffix(r audit.AuditResult) string {
	if r.Line == 0 {
		return ""
	}
	return fmt.Sprintf(":%d", r.Line)
}

// findingID names a finding so the cursor can find it again after a rescan.
func findingID(r audit.AuditResult) string { return r.KeyPath + "\x00" + r.Message }

// fixText is the finding's fix, its file written the way paths are shown.
func fixText(r audit.AuditResult) string {
	fix := r.Fix
	if r.KeyPath != "" {
		fix = strings.ReplaceAll(fix, r.KeyPath, kit.DisplayPath(r.KeyPath))
	}
	return kit.StripControl(fix)
}

// keepSelection is where the cursor goes when a list's items change from prev
// to next: on the item it was on, told apart from equal ones by their order,
// or where it was when that item is gone.
func keepSelection[T any](prev, next []T, cursor int, id func(T) string) int {
	if cursor >= len(prev) {
		return cursor
	}
	want, nth := id(prev[cursor]), 0
	for _, it := range prev[:cursor] {
		if id(it) == want {
			nth++
		}
	}
	found := -1
	for i, it := range next {
		if id(it) != want {
			continue
		}
		found = i
		if nth == 0 {
			break
		}
		nth--
	}
	if found < 0 {
		return cursor
	}
	return found
}

// faintUnless is the style of a secondary column: faint, except in the selected
// row, where faint text reads badly on the fill.
func faintUnless(selected bool) func(string) string {
	if selected {
		return nil
	}
	return kit.Faint
}

// withMove puts the movement hint first when there is a row to move over.
func withMove(l kit.List, actions []key.Binding) []key.Binding {
	if l.Len() == 0 {
		return actions
	}
	return append([]key.Binding{kit.KeyMove.Bind("move")}, actions...)
}

// countNoun writes n with the noun in the number that fits: "1 entry".
func countNoun(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// detailLine is one wrapped line of a details view before it is styled: a huge
// value makes thousands, and only the ones on screen are worth drawing.
type detailLine struct {
	label, value string
	alone        bool // the value has the whole line, without a label column
}

func (l detailLine) render(labelWidth int) string {
	if l.alone {
		return "  " + l.value
	}
	return kit.KV(l.label, l.value, labelWidth)
}

// wrapDetail are one label's lines in a details view width cells wide: a long
// value wraps under itself, and further values share the label. A single word
// too long for its column but not for the line (a fingerprint, a path) goes on
// its own line rather than being split.
func wrapDetail(width, labelWidth int, label string, values ...string) []detailLine {
	var out []detailLine
	for _, v := range values {
		beside := kit.KVWidth(labelWidth, width)
		if n := kit.Width(v); n > beside && n <= width-2-kit.RightMargin && !strings.Contains(v, " ") {
			out = append(out, detailLine{label: label}, detailLine{value: v, alone: true})
			label = ""
			continue
		}
		for _, l := range kit.Wrap(v, beside) {
			out = append(out, detailLine{label: label, value: l})
			label = ""
		}
	}
	return out
}

// detailRows are wrapDetail's lines, drawn.
func detailRows(width, labelWidth int, label string, values ...string) []string {
	var out []string
	for _, l := range wrapDetail(width, labelWidth, label, values...) {
		out = append(out, l.render(labelWidth))
	}
	return out
}

// ── state ────────────────────────────────────────────────────────────────────

func (m auditModel) visible() []audit.AuditResult {
	q := strings.ToLower(m.filter.Query())
	if q == "" {
		return m.items
	}
	var out []audit.AuditResult
	for _, r := range m.items {
		if strings.Contains(strings.ToLower(string(r.Severity)+" "+r.KeyPath+" "+r.Message), q) {
			out = append(out, r)
		}
	}
	return out
}

func (m auditModel) selected() (audit.AuditResult, bool) {
	v := m.visible()
	if c := m.list.Cursor(); c < len(v) {
		return v[c], true
	}
	return audit.AuditResult{}, false
}

// keyOf is the key a finding is about, by any of its files.
func (m auditModel) keyOf(r audit.AuditResult) (keys.Key, bool) {
	if r.KeyPath == "" {
		return keys.Key{}, false
	}
	for _, k := range m.keys {
		if slices.Contains([]string{k.IdentityPath(), k.PublicKeyPath, k.UnparsedPrivatePath}, r.KeyPath) {
			return k, true
		}
	}
	return keys.Key{}, false
}

// isLeftover reports whether the finding is about a working file in the SSH
// directory that app.RemoveLeftover accepts and that is safe to lose.
func (m auditModel) isLeftover(r audit.AuditResult) bool {
	return r.KeyPath != "" && m.sshDir != "" && r.Message != audit.MessageSetAside &&
		filepath.Dir(r.KeyPath) == filepath.Clean(m.sshDir) &&
		fsutil.IsLeftover(filepath.Base(r.KeyPath))
}

// auditHead is the rows above the table: grade, counts and a blank one.
const auditHead = 3

// layout gives the list the rows left under the grade and the table header,
// less the selected row's file and fix lines and the footer.
func (m auditModel) layout() auditModel {
	height := m.height - auditHead - 2
	if !kit.WantsSplit(m.width) {
		height -= 2
	}
	m.list = m.list.SetRows(kit.ListRows(m.list.Len(), height))
	return m
}

// show brings the list up to date after the findings or the filter changed
// from prev, keeping the selected finding.
func (m auditModel) show(prev []audit.AuditResult) auditModel {
	next, from := m.visible(), m.list.Cursor()
	if len(prev) == 0 {
		prev, from = m.unfiltered, m.unfilteredAt
	}
	at := keepSelection(prev, next, from, findingID)
	m.list = m.list.SetLen(len(next)).Select(at)
	return m.layout()
}

// ── keys ─────────────────────────────────────────────────────────────────────

// leftoverRemovedMsg reports a working file removed from the SSH directory.
type leftoverRemovedMsg struct{ path string }

func removeLeftoverCmd(sshDir, path string) tea.Cmd {
	return func() tea.Msg {
		if err := app.RemoveLeftover(sshDir, path); err != nil {
			return errMsg{err}
		}
		return leftoverRemovedMsg{path: path}
	}
}

func (m auditModel) update(msg tea.Msg) (auditModel, tea.Cmd) {
	switch msg := msg.(type) {
	case leftoverRemovedMsg:
		return m, tea.Batch(showStatus(statusSuccess, "removed "+kit.DisplayPath(msg.path)), reloadCmd())
	case tea.KeyMsg:
		return m.updateKey(msg)
	}
	return m, nil
}

func (m auditModel) updateKey(msg tea.KeyMsg) (auditModel, tea.Cmd) {
	if m.filter.Typing() {
		prev := m.visible()
		m.filter, _ = m.filter.Update(msg, m.width-1)
		return m.show(prev), nil
	}
	if l, ok := m.list.Update(msg); ok {
		m.list = l
		return m, nil
	}
	switch {
	case kit.KeyFilter.Is(msg) && len(m.items) > 0:
		if m.filter.Query() == "" {
			m.unfiltered, m.unfilteredAt = m.visible(), m.list.Cursor()
		}
		m.filter = m.filter.Open()
		return m, nil
	case kit.KeyBack.Is(msg):
		prev := m.visible()
		m.filter = m.filter.Clear()
		return m.show(prev), nil
	}

	res, ok := m.selected()
	if !ok {
		return m, nil
	}
	switch {
	case kit.KeyOpen.Is(msg):
		if k, ok := m.keyOf(res); ok {
			return m, openKey(k)
		}
	case kit.KeyCopy.Is(msg):
		if res.KeyPath == "" {
			return m, showStatus(statusNotice, "this finding is not about a file")
		}
		return m, func() tea.Msg { return copyMsg{text: res.KeyPath, what: "path"} }
	case kit.KeyDelete.Is(msg):
		if res.Message == audit.MessageSetAside {
			original := strings.TrimSuffix(filepath.Base(res.KeyPath), fsutil.SetAsideSuffix)
			return m, showStatus(statusNotice, kit.StripControl(original)+" is missing, so put this file back instead")
		}
		if !m.isLeftover(res) {
			return m, showStatus(statusNotice, "only leftover working files can be removed here")
		}
		question := fmt.Sprintf("remove %s? It may hold a private key, and this cannot be undone",
			kit.DisplayPath(res.KeyPath))
		return m, askConfirm(question, "remove",
			runBusy("removing "+kit.StripControl(filepath.Base(res.KeyPath)), removeLeftoverCmd(m.sshDir, res.KeyPath)))
	}
	return m, nil
}

// ── view ─────────────────────────────────────────────────────────────────────

func (m auditModel) view() string {
	lines := m.gradeLines()
	switch {
	case len(m.items) == 0:
		lines = append(lines, "  "+kit.Mark(kit.ToneOK)+"  "+kit.Faint("no issues found"))
	case m.list.Len() == 0:
		lines = append(append(lines, m.tableLines(m.width, true)...), kit.Empty("no findings match the filter · esc clears it"))
	case kit.WantsSplit(m.width):
		listW, detailsW := kit.SplitWidths(m.width)
		details := m.detailLines(detailsW)
		details = details[:max(min(len(details), m.height-auditHead), 0)]
		lines = append(lines, kit.Split(m.tableLines(listW, false), details, listW)...)
	default:
		lines = append(lines, m.tableLines(m.width, true)...)
	}
	return strings.Join(lines, "\n")
}

// gradeLines are the score bar and the counts by severity.
func (m auditModel) gradeLines() []string {
	r := m.report
	grade := gradeStyle(r.Grade).Render(string(r.Grade))
	counts := strings.Join([]string{
		kit.Toned(kit.ToneDanger, fmt.Sprintf("%d critical", r.CriticalCount)),
		kit.Toned(kit.ToneWarning, countNoun(r.WarningCount, "warning", "warnings")),
		kit.Toned(kit.ToneInfo, fmt.Sprintf("%d info", r.InfoCount)),
	}, "  ·  ")
	return []string{
		fmt.Sprintf("  Grade %s  %s  %3d/100", grade, ScoreBar(r.Points, max(m.width-22, 10)), r.Points),
		strings.Repeat(" ", 11) + counts,
		"",
	}
}

// fileWidth is the File column: the longest name, capped so the message keeps
// most of a narrow row.
func (m auditModel) fileWidth(width int) int {
	limit := 16
	if width >= 100 {
		limit = 32
	}
	w := len("File")
	for _, r := range m.items {
		w = max(w, kit.Width(findingName(r)))
	}
	return min(w, limit)
}

// tableLines are the findings table width cells wide. under puts the selected
// finding's file and fix below its row, where there is no details pane.
func (m auditModel) tableLines(width int, under bool) []string {
	t := kit.NewTable(width-2-kit.RightMargin,
		kit.Column{Title: "Severity", Width: kit.BadgeWidth},
		kit.Column{Title: "File", Width: m.fileWidth(width)},
		kit.Column{Title: "Finding", Min: 20},
	)
	visible := m.visible()
	lines := t.Header(width)
	start, end := m.list.Window()
	for i := start; i < min(end, len(visible)); i++ {
		r, selected := visible[i], i == m.list.Cursor()
		row := t.Row(
			kit.Cell{Raw: kit.Badge(auditTone(r.Severity), string(r.Severity))},
			kit.Cell{Text: findingName(r), Style: faintUnless(selected)},
			kit.Cell{Text: r.Message},
		)
		lines = append(lines, kit.Row(row, width-kit.RightMargin, selected))
		if selected && under {
			lines = append(lines, underLines(r, width)...)
		}
	}
	return append(lines, m.list.Footer()...)
}

// underLines are a finding's file and fix, starting at the File column. Both
// lines are always there, so the rows below do not move with the cursor.
func underLines(r audit.AuditResult, width int) []string {
	indent := strings.Repeat(" ", 2+kit.BadgeWidth+2)
	room := width - len(indent) - len("file  ") - kit.RightMargin
	return []string{
		indent + kit.Faint("file  "+kit.FitLeft(findingPath(r), room)),
		indent + kit.Faint("fix   "+kit.FitRight(kit.Dash(fixText(r)), room)),
	}
}

// detailLines are the details pane: the whole of the selected finding.
func (m auditModel) detailLines(width int) []string {
	r, ok := m.selected()
	if !ok {
		return nil
	}
	const labelW = 8
	title := findingName(r)
	if r.KeyPath == "" {
		title = string(r.Category)
	}
	out := []string{kit.Section(title, width), ""}
	out = append(out, kit.KV("Severity", kit.Badge(auditTone(r.Severity), string(r.Severity)), labelW))
	out = append(out, detailRows(width, labelW, "Finding", kit.StripControl(r.Message))...)
	out = append(out, detailRows(width, labelW, "File", findingPath(r))...)
	return append(out, detailRows(width, labelW, "Fix", kit.Dash(fixText(r)))...)
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m auditModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	return m.layout()
}

func (m auditModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	next, cmd := m.update(msg)
	return next, cmd
}

// actions are the keys that do something to the list as it is now.
func (m auditModel) actions() []key.Binding {
	var out []key.Binding
	if r, ok := m.selected(); ok {
		if _, ok := m.keyOf(r); ok {
			out = append(out, kit.KeyOpen.Bind("open key"))
		}
		if r.KeyPath != "" && m.clip != app.ClipboardNone {
			out = append(out, kit.KeyCopy.Bind("copy path"))
		}
		if m.isLeftover(r) {
			out = append(out, kit.KeyDelete.Bind("remove"))
		}
	}
	if len(m.items) > 0 {
		out = append(out, kit.KeyFilter.Bind("filter"))
	}
	if m.filter.Query() != "" {
		out = append(out, kit.KeyBack.Bind("clear filter"))
	}
	return out
}

func (m auditModel) bindings() []key.Binding {
	if m.filter.Typing() {
		return m.filter.Keys()
	}
	return withMove(m.list, m.actions())
}

func (m auditModel) helpBindings() []key.Binding { return append(kit.ListKeys(), m.actions()...) }

func (m auditModel) capturing() bool { return m.filter.Typing() }

func (m auditModel) inputLine(w int) string { return m.filter.Line(w) }

func (m auditModel) summary() string {
	return fmt.Sprintf("grade %s · %d/100", m.report.Grade, m.report.Points)
}

func (m auditModel) refresh(d *appData) screen {
	prev := m.visible()
	m.report, m.items = d.report, bySeverity(d.report.Results)
	m.sshDir, m.keys, m.clip = d.sshDir, d.keys, d.clip
	return m.show(prev)
}
