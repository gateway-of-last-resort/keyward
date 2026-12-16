package ui

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// keyListModel is the SSH Keys tab: the key table with its filter and, on a
// wide terminal, a pane about the selected key.
type keyListModel struct {
	width, height int
	sshDir        string
	items         []keyListItem
	shown         []int // indexes into items that pass the filter
	list          kit.List
	filter        kit.Filter
	before        string   // the key selected when the filter was last opened
	data          *appData // what the last refresh delivered
}

type keyListItem struct {
	key      keys.Key
	severity audit.Severity // the worst finding, "" for none
}

// The Agent column is the first to give way: it shows only while the name keeps
// this much room next to it. The split view is narrow on purpose and asks less.
const (
	keyNameRoom      = 40
	keyNameRoomSplit = 28
)

func newKeyListModel(ks []keys.Key, results []audit.AuditResult, sshDir string) keyListModel {
	m := keyListModel{
		sshDir: sshDir,
		items:  keyItems(ks, results),
		filter: kit.NewFilter("name, comment or algorithm"),
		data:   &appData{sshDir: sshDir, keys: ks, report: audit.AuditReport{Results: results}},
	}
	return m.rebuild("")
}

func keyItems(ks []keys.Key, results []audit.AuditResult) []keyListItem {
	rank := map[audit.Severity]int{audit.Info: 1, audit.Warning: 2, audit.Critical: 3}
	worst := map[string]audit.Severity{}
	for _, r := range results {
		if rank[r.Severity] > rank[worst[r.KeyPath]] {
			worst[r.KeyPath] = r.Severity
		}
	}
	items := make([]keyListItem, len(ks))
	for i, k := range ks {
		// The audit files findings under the identity path: the public one for a
		// public-only key.
		items[i] = keyListItem{key: k, severity: worst[k.IdentityPath()]}
	}
	return items
}

// keysSummary is the header text of the SSH Keys tab, for a body width cells
// wide. The agent count is left out where it would not fit.
func keysSummary(ks []keys.Key, agent app.Agent, width int) string {
	s := fmt.Sprintf("%d keys", len(ks))
	if len(ks) == 1 {
		s = "1 key"
	}
	if !agent.Available {
		return s
	}
	n := 0
	for _, k := range ks {
		if agent.Loaded[k.Fingerprint] {
			n++
		}
	}
	if full := fmt.Sprintf("%s · %d in agent", s, n); kit.Width(full) <= summaryRoom(width) {
		return full
	}
	return s
}

// keyAlgoName shortens a key type for the table: "ssh-ed25519" reads as
// "ed25519", and the bit size already tells the ECDSA curves apart.
func keyAlgoName(t string) string {
	t, _, _ = strings.Cut(t, "@")
	t, cert := strings.CutSuffix(t, "-cert-v01")
	t, sk := strings.CutPrefix(t, "sk-")
	t = strings.TrimPrefix(t, "ssh-")
	if strings.HasPrefix(t, "ecdsa") {
		t = "ecdsa"
	}
	if sk {
		t = "sk-" + t
	}
	if cert {
		t += "-cert"
	}
	return t
}

func keyTone(s audit.Severity) (kit.Tone, string) {
	switch s {
	case audit.Critical:
		return kit.ToneDanger, string(s)
	case audit.Warning:
		return kit.ToneWarning, string(s)
	case audit.Info:
		return kit.ToneInfo, string(s)
	}
	return kit.ToneOK, "OK"
}

// name is how the tab calls a key: its path inside the SSH directory.
func (m keyListModel) name(k keys.Key) string {
	return kit.StripControl(kit.RelPath(m.sshDir, k.IdentityPath()))
}

func (m keyListModel) matches(k keys.Key, query string) bool {
	q := strings.ToLower(query)
	return strings.Contains(strings.ToLower(m.name(k)), q) ||
		strings.Contains(strings.ToLower(k.Comment), q) ||
		strings.Contains(strings.ToLower(k.Algorithm), q)
}

// rebuild applies the filter and puts the cursor on the key at path, or leaves
// it where it was when that key is not shown.
func (m keyListModel) rebuild(path string) keyListModel {
	m.shown = nil
	at := -1
	for i, it := range m.items {
		if !m.matches(it.key, m.filter.Query()) {
			continue
		}
		if path != "" && it.key.IdentityPath() == path {
			at = len(m.shown)
		}
		m.shown = append(m.shown, i)
	}
	m.list = m.list.SetLen(len(m.shown))
	if at >= 0 {
		m.list = m.list.Select(at)
	}
	return m.fit()
}

// fit gives the list the lines under the table header, keeping two back for the
// footer when it scrolls.
func (m keyListModel) fit() keyListModel {
	m.list = m.list.SetRows(kit.ListRows(len(m.shown), m.height-2))
	return m
}

func (m keyListModel) selected() (keys.Key, bool) {
	if i := m.list.Cursor(); i < len(m.shown) {
		return m.items[m.shown[i]].key, true
	}
	return keys.Key{}, false
}

func (m keyListModel) selectedPath() string {
	k, ok := m.selected()
	if !ok {
		return ""
	}
	return k.IdentityPath()
}

func (m keyListModel) canCopy() bool { return m.data.clip != app.ClipboardNone }

// copyBlock says why the public key of k cannot be copied, or "".
func (m keyListModel) copyBlock(k keys.Key) string {
	switch {
	case !m.canCopy():
		return app.ErrNoClipboard.Error()
	case k.PublicKeyPath == "":
		return "this key has no public key file to copy"
	}
	return ""
}

// agentBlock says why k cannot be added to the ssh-agent, or "".
func (m keyListModel) agentBlock(k keys.Key) string {
	a := m.data.agent
	switch {
	case canAddToAgent(m.data, k):
		return ""
	case !a.Available:
		return agentMissing(a)
	case k.PrivateKeyPath == "" || k.Fingerprint == "":
		return "no usable private key to add to the ssh-agent"
	}
	return "already in the ssh-agent"
}

func (m keyListModel) typeFilter(km tea.KeyMsg) keyListModel {
	was := m.selectedPath()
	var changed bool
	m.filter, changed = m.filter.Update(km, m.width-1)
	switch {
	case !changed:
		return m
	case m.filter.Typing() && m.filter.Query() != "":
		// As on every tab: the selected key stays selected while it matches,
		// else the first match is.
		m = m.rebuild(was)
		if m.selectedPath() != was {
			m.list = m.list.Select(0)
		}
		return m
	}
	return m.unfiltered(was)
}

// unfiltered rebuilds the rows once the query is gone: on the key at was, or,
// when the query matched nothing, on the one selected before filtering.
func (m keyListModel) unfiltered(was string) keyListModel {
	if was == "" {
		was = m.before
	}
	return m.rebuild(was)
}

// act is what a key press does to the selected key.
func (m keyListModel) act(km tea.KeyMsg, k keys.Key) tea.Cmd {
	switch {
	case kit.KeyOpen.Is(km):
		return pushLayer(newKeyDetailModel(k, nil, nil, false))
	case kit.KeyCopy.Is(km):
		if why := m.copyBlock(k); why != "" {
			return showStatus(statusNotice, why)
		}
		return func() tea.Msg {
			line, err := app.PublicKeyLine(k)
			return copyMsg{text: line, what: "public key", err: err}
		}
	case kit.KeyAgent.Is(km):
		if why := m.agentBlock(k); why != "" {
			return showStatus(statusNotice, why)
		}
		return addKeyToAgent(k)
	case kit.KeyDelete.Is(km):
		return askDeleteKey(k)
	}
	return nil
}

// ── view ─────────────────────────────────────────────────────────────────────

// tableLines is the table header, the rows in view and the footer, width cells
// wide.
func (m keyListModel) tableLines(width int, split bool) []string {
	algoW, bitsW := len("Algorithm"), len("Bits")
	for _, it := range m.items {
		algoW = max(algoW, kit.Width(keyAlgoName(it.key.Algorithm)))
		bitsW = max(bitsW, len(strconv.Itoa(it.key.BitSize)))
	}
	rowW := width - 2 - kit.RightMargin // less the gutter and the margin
	room := keyNameRoom
	if split {
		room = keyNameRoomSplit
	}
	const agentW, gaps = len("Agent"), 4 * 2
	withAgent := m.data.agent.Available && rowW-algoW-bitsW-agentW-kit.BadgeWidth-gaps >= room

	cols := []kit.Column{
		{Title: "Name", Min: 20},
		{Title: "Algorithm", Width: algoW, Drop: 1},
		{Title: "Bits", Width: bitsW, Drop: 2},
	}
	if withAgent {
		cols = append(cols, kit.Column{Title: "Agent", Width: agentW, Drop: 3})
	}
	table := kit.NewTable(rowW, append(cols, kit.Column{Title: "Status", Width: kit.BadgeWidth})...)

	lines := table.Header(width)
	switch {
	case len(m.items) == 0:
		return append(lines, kit.Empty("no keys · press a to create one or i to import one"))
	case len(m.shown) == 0:
		return append(lines, kit.Empty("no keys match the filter · esc clears it"))
	}
	start, end := m.list.Window()
	for i := start; i < end; i++ {
		row := table.Row(m.cells(m.items[m.shown[i]], withAgent)...)
		lines = append(lines, kit.Row(row, width-kit.RightMargin, i == m.list.Cursor()))
	}
	return append(lines, m.list.Footer()...)
}

func (m keyListModel) cells(it keyListItem, withAgent bool) []kit.Cell {
	k := it.key
	name := m.name(k)
	bits := "-"
	if k.BitSize > 0 {
		bits = strconv.Itoa(k.BitSize)
	}
	cells := []kit.Cell{
		{Text: name, CutHead: strings.ContainsRune(name, filepath.Separator)},
		{Text: kit.Dash(keyAlgoName(k.Algorithm))},
		{Text: bits},
	}
	if withAgent {
		var dot kit.Cell
		if m.data.agent.Loaded[k.Fingerprint] {
			dot = kit.Cell{Text: "●", Style: func(s string) string { return kit.Toned(kit.ToneOK, s) }}
		}
		cells = append(cells, dot)
	}
	tone, label := keyTone(it.severity)
	return append(cells, kit.Cell{Raw: kit.Badge(tone, label)})
}

// paneLines is the pane next to the list: what there is to know about k
// without opening it.
func (m keyListModel) paneLines(k keys.Key, width int) []string {
	const labelW = 12
	valueW := kit.KVWidth(labelW, width)
	lines := []string{
		" " + kit.Label(kit.FitLeft(m.name(k), width-1-kit.RightMargin)),
		strings.TrimPrefix(kit.Rule(width+1), " "),
	}
	text, faint := detailValueStyle.Render, dimStyle.Render
	add := func(label, value string, render func(...string) string) {
		for i, l := range kit.Wrap(value, valueW) {
			if i > 0 {
				label = ""
			}
			lines = append(lines, kit.KV(label, render(l), labelW))
		}
	}
	orNone := func(label, value string) {
		if value == "" {
			add(label, "none", faint)
			return
		}
		add(label, value, text)
	}

	var meta storage.KeyMetadata
	if m.data.store != nil && k.Fingerprint != "" {
		meta, _ = storage.Get(*m.data.store, k.Fingerprint)
	}
	var findings []audit.AuditResult
	for _, r := range m.data.report.Results {
		if r.KeyPath == k.IdentityPath() {
			findings = append(findings, r)
		}
	}

	add("Comment", kit.Dash(kit.StripControl(k.Comment)), text)
	// A fingerprint is one word: too long for its column, it takes the next
	// line whole rather than being split.
	if fp := kit.Dash(k.Fingerprint); kit.Width(fp) <= valueW {
		add("Fingerprint", fp, text)
	} else {
		lines = append(lines, kit.KV("Fingerprint", "", labelW), "  "+text(kit.FitRight(fp, width-2-kit.RightMargin)))
	}
	add("Passphrase", kit.YesNo(k.HasPassphrase, k.PrivateKeyPath != ""), text)
	// The agent row comes styled, so lipgloss wraps it rather than kit.Wrap.
	agent := detailValueStyle.Width(valueW).Render(agentField(m.data.agent, k.Fingerprint))
	for i, l := range strings.Split(agent, "\n") {
		label := ""
		if i == 0 {
			label = "ssh-agent"
		}
		lines = append(lines, kit.KV(label, l, labelW))
	}
	switch hosts := hostsField(m.data, k); {
	case hosts != kit.None(""):
		add("Hosts", hosts, text)
	case !k.IsPublicOnly && keys.IsDefaultIdentity(k.IdentityPath()):
		add("Hosts", "default key: ssh offers it to hosts without IdentityFile", faint)
	default:
		add("Hosts", hosts, faint)
	}
	orNone("Tags", kit.StripControl(strings.Join(meta.Tags, ", ")))
	note := strings.Split(strings.TrimSpace(meta.Note), "\n")
	for i := range note {
		note[i] = kit.StripControl(note[i])
	}
	orNone("Note", strings.Join(note, "\n"))

	lines = append(lines, "", " "+kit.Label("Findings"))
	for _, r := range findings {
		tone, _ := keyTone(r.Severity)
		for i, l := range kit.Wrap(kit.StripControl(r.Message), width-3-kit.RightMargin) {
			mark := " "
			if i == 0 {
				mark = kit.Mark(tone)
			}
			lines = append(lines, " "+mark+" "+text(l))
		}
	}
	if len(findings) == 0 {
		lines = append(lines, " "+faint("none"))
	}
	if m.height > 0 && len(lines) > m.height {
		lines = append(lines[:m.height-1], " "+faint("… enter shows the rest"))
	}
	return lines
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m keyListModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	return m.fit()
}

func (m keyListModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	if m.filter.Typing() {
		return m.typeFilter(km), nil
	}
	if list, ok := m.list.Update(km); ok {
		m.list = list
		return m, nil
	}
	switch {
	case kit.KeyFilter.Is(km):
		if path := m.selectedPath(); path != "" {
			m.before = path
		}
		m.filter = m.filter.Open()
	case kit.KeyBack.Is(km) && m.filter.Active():
		was := m.selectedPath()
		m.filter = m.filter.Clear()
		return m.unfiltered(was), nil
	case kit.KeyAdd.Is(km):
		return m, pushLayer(newGenerateModel(m.sshDir))
	case kit.KeyImport.Is(km):
		return m, pushLayer(newImportModel(m.sshDir))
	default:
		if k, ok := m.selected(); ok {
			return m, m.act(km, k)
		}
	}
	return m, nil
}

func (m keyListModel) view() string {
	listW, paneW := m.width, 0
	if kit.WantsSplit(m.width) && len(m.items) > 0 {
		listW, paneW = kit.SplitWidths(m.width)
	}
	lines := m.tableLines(listW, paneW > 0)
	if paneW > 0 {
		var pane []string
		if k, ok := m.selected(); ok {
			pane = m.paneLines(k, paneW)
		}
		lines = kit.Split(lines, pane, listW)
	}
	return strings.Join(lines, "\n")
}

func (m keyListModel) bindings() []key.Binding {
	if m.filter.Typing() {
		return m.filter.Keys()
	}
	k, ok := m.selected()
	var out []key.Binding
	if ok {
		out = append(out, kit.KeyMove.Bind("move"), kit.KeyOpen.Bind("open"))
	}
	if len(m.items) > 0 {
		out = append(out, kit.KeyFilter.Bind("filter"))
	}
	if m.filter.Active() {
		out = append(out, kit.KeyBack.Bind("clear filter"))
	}
	out = append(out, kit.KeyAdd.Bind("new key"), kit.KeyImport.Bind("import"))
	if !ok {
		return out
	}
	if m.copyBlock(k) == "" {
		out = append(out, kit.KeyCopy.Bind("copy pubkey"))
	}
	if m.agentBlock(k) == "" {
		out = append(out, kit.KeyAgent.Bind("add to agent"))
	}
	return append(out, kit.KeyDelete.Bind("delete"))
}

func (m keyListModel) helpBindings() []key.Binding {
	out := append(kit.ListKeys(), kit.KeyFilter.Bind("filter"), kit.KeyBack.Bind("clear filter"),
		kit.KeyAdd.Bind("new key"), kit.KeyImport.Bind("import a key"), kit.KeyOpen.Bind("open details"))
	if m.canCopy() {
		out = append(out, kit.KeyCopy.Bind("copy public key"))
	}
	if m.data.agent.Available {
		out = append(out, kit.KeyAgent.Bind("add to ssh-agent"))
	}
	return append(out, kit.KeyDelete.Bind("delete"))
}

func (m keyListModel) capturing() bool { return m.filter.Typing() }

func (m keyListModel) inputLine(width int) string { return m.filter.Line(width) }

func (m keyListModel) summary() string {
	return keysSummary(m.data.keys, m.data.agent, m.width)
}

// refresh rebuilds the rows from d, keeping the filter and the selected key.
func (m keyListModel) refresh(d *appData) screen {
	was := m.selectedPath()
	m.items, m.sshDir, m.data = keyItems(d.keys, d.report.Results), d.sshDir, d
	return m.rebuild(was)
}
