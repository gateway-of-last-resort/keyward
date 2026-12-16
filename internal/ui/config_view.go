package ui

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// ── layout ────────────────────────────────────────────────────────────────────

// layout fits both lists to the config as it is and to the body, keeping the
// selection on a listed block.
func (m configModel) layout() configModel {
	if m.cfg == nil {
		return m
	}
	m.block = max(min(m.block, len(m.cfg.Blocks)-1), 0)
	vis := m.visibleBlocks()
	if len(vis) > 0 && m.blockPos() < 0 {
		m = m.selectBlock(vis[0])
	}
	pos, n := max(m.blockPos(), 0), len(vis)
	switch m.edit {
	case editAddHost:
		pos, n = n, n+1
	case editCopyHost:
		pos, n = pos+1, n+1
	}
	avail := m.paneAvail()
	m.hosts = m.hosts.SetLen(n).SetRows(kit.ListRows(n, avail)).Select(pos)

	m.input.Placeholder = ""
	if m.edit == editAddHost {
		m.input.Placeholder = kit.FitRight("host pattern, e.g. myserver", max(m.inputWidth()-1, 2))
	}

	tokens := 0
	if m.hasBlock() {
		tokens = len(paramTokens(m.cfg.Blocks[m.block]))
	}
	m.params = m.params.SetLen(tokens)
	pAvail := avail - len(m.headerNote(m.paramsWidth()))
	if m.adding {
		natural := len(strings.Split(m.form.SetSize(m.paramsWidth(), 0).View(), "\n"))
		formH := min(natural, max(pAvail-2, 3))
		m.form = m.form.SetSize(m.paramsWidth(), formH)
		pAvail -= formH + 1
	}
	pAvail -= len(m.cursorNote())
	m.params = m.params.SetRows(kit.ListRows(tokens, pAvail))
	return m
}

// paneAvail is the lines each pane has under its title and rule.
func (m configModel) paneAvail() int {
	avail := m.height - 2
	if m.globalNote() != "" {
		avail--
	}
	return avail
}

// paneWidths splits the body about 30/70 between Hosts and Parameters, the
// divider between them excluded.
func (m configModel) paneWidths() (left, right int) {
	left = max((m.width-3)*3/10, 22)
	return left, max(m.width-left-3, 20)
}

func (m configModel) paramsWidth() int {
	_, right := m.paneWidths()
	return right
}

// hostTextWidth is the room for a host's name and hint in a Hosts pane w
// wide: the gutter goes before it, the finding mark and a space after.
func hostTextWidth(w int) int { return max(w-5, 8) }

// paramColumns are the key and value columns of a Parameters pane w wide.
// The key column is as wide as the longest key of the selected block, within
// limits, so a long key cuts itself short instead of pushing the values.
func (m configModel) paramColumns(w int) (keyW, valueW int) {
	room := max(w-2-2-kit.RightMargin, 14) // gutter, then the mark column
	longest := 0
	if m.cfg != nil && m.block < len(m.cfg.Blocks) {
		for _, t := range m.cfg.Blocks[m.block].Tokens {
			if t.Type == config.PARAM {
				longest = max(longest, kit.Width(kit.StripControl(t.Key)))
			}
		}
	}
	keyW = max(min(longest, 24, room*2/5), 4)
	return keyW, max(room-keyW-2, 4)
}

// ── view ──────────────────────────────────────────────────────────────────────

func (m configModel) view() string {
	switch {
	case m.cfg == nil && m.cfgErr != nil:
		reason := m.cfgErr
		var pe *fs.PathError
		if errors.As(reason, &pe) {
			reason = pe.Err
		}
		text := "cannot read " + kit.DisplayPath(m.configPath()) + ": " + reason.Error()
		return strings.Join(issueNote(config.LevelError, text, m.width, 3), "\n")
	case m.cfg == nil:
		const head, tail = "no config at ", " · press a to create it"
		room := max(m.width-2-kit.RightMargin-kit.Width(head)-kit.Width(tail), 8)
		return kit.Empty(head + kit.FitLeft(kit.DisplayPath(m.configPath()), room) + tail)
	}
	var lines []string
	if note := m.globalNote(); note != "" {
		lines = append(lines, note)
	}
	left, right := m.paneWidths()
	lines = append(lines, kit.Split(m.hostsPane(left), m.paramsPane(right), left)...)
	if m.height > 0 && len(lines) > m.height {
		lines = lines[:m.height]
	}
	return strings.Join(lines, "\n")
}

// paneTitle is a pane's title, bright while the pane has the keys.
func paneTitle(title string, focused bool) string {
	if focused {
		return "  " + kit.Label(title)
	}
	return "  " + kit.Faint(title)
}

func (m configModel) hostsPane(w int) []string {
	lines := []string{paneTitle("Hosts", !m.paneRight), kit.Rule(w)}
	vis := m.visibleBlocks()
	ins := -1 // the row of a host being added
	switch m.edit {
	case editAddHost:
		ins = len(vis)
	case editCopyHost:
		ins = m.blockPos() + 1
	}
	shared := m.sharedPatterns()
	start, end := m.hosts.Window()
	for i := start; i < end; i++ {
		switch {
		case i == ins:
			lines = append(lines, kit.Gutter(true)+m.inputView(w-3))
		case ins >= 0 && i > ins:
			lines = append(lines, m.hostRow(vis[i-1], w, shared))
		case i < len(vis):
			lines = append(lines, m.hostRow(vis[i], w, shared))
		}
	}
	if len(vis) == 0 && ins < 0 {
		text := "no hosts yet"
		if m.filter.Query() != "" {
			text = "no hosts match the filter · esc clears it"
		}
		lines = append(lines, kit.Empty(kit.FitRight(text, w-3)))
	}
	return append(lines, m.hosts.Footer()...)
}

// hostRow draws block idx in a Hosts pane w wide. Blocks sharing a pattern
// look alike, so each shows what sets it apart; without it reordering them
// changes nothing on screen. While the Parameters pane has the keys the list
// dims and the selected host stays bright as the anchor of what it shows.
func (m configModel) hostRow(idx, w int, shared map[string]int) string {
	b := &m.cfg.Blocks[idx]
	adding := m.edit == editAddHost || m.edit == editCopyHost
	sel := idx == m.block && !adding
	if sel && m.edit == editRename {
		return kit.Gutter(true) + m.inputView(w-3)
	}
	tw := hostTextWidth(w)
	name := kit.FitRight(hostName(b), tw)
	hint, gap := "", ""
	if room := tw - kit.Width(name) - 2; shared[b.Pattern] > 1 && room >= 4 {
		if h := blockHint(b); h != "" {
			hint, gap = kit.FitRight(kit.StripControl(h), room), "  "
		}
	}
	pad := strings.Repeat(" ", max(tw-kit.Width(name+gap+hint), 0))
	mark := " " + m.blockMark(b)
	switch {
	case sel && !m.paneRight:
		return kit.Row(name+gap+hint+pad+mark, w, true)
	case sel:
		return kit.Gutter(true) + nameStyle.Bold(true).Render(name) + gap + kit.Faint(hint) + pad + mark
	case !m.paneRight:
		return "  " + nameStyle.Render(name) + gap + kit.Faint(hint) + pad + mark
	}
	return "  " + kit.Faint(name+gap+hint) + pad + mark
}

// blockMark is the mark of the worst finding in block b, or a blank.
func (m configModel) blockMark(b *config.Block) string {
	issues := m.issuesIn(b)
	if len(issues) == 0 {
		return " "
	}
	level := config.LevelWarning
	for _, r := range issues {
		level = max(level, r.Level)
	}
	return kit.Mark(issueTone(level))
}

func issueTone(level config.ValidationLevel) kit.Tone {
	if level == config.LevelError {
		return kit.ToneDanger
	}
	return kit.ToneWarning
}

func (m configModel) paramsPane(w int) []string {
	lines := []string{paneTitle("Parameters", m.paneRight), kit.Rule(w)}
	if !m.hasBlock() {
		return lines
	}
	blk := &m.cfg.Blocks[m.block]
	issues := m.issuesIn(blk)
	lines = append(lines, m.headerNote(w)...)
	tokens := paramTokens(*blk)
	keyW, valueW := m.paramColumns(w)
	start, end := m.params.Window()
	for i := start; i < end; i++ {
		t := tokens[i]
		t.Key, t.Value, t.Comment = kit.StripControl(t.Key), kit.StripControl(t.Value), kit.StripControl(t.Comment)
		cur := i == m.params.Cursor()
		if cur && m.edit == editValue {
			lines = append(lines, kit.Gutter(true)+editingParamStyle.Render(kit.Pad(kit.FitRight(t.Key, keyW), keyW))+
				"  "+m.inputView(valueW))
			if m.editErr != "" {
				lines = append(lines, strings.Repeat(" ", 2+keyW+2)+kit.Danger(kit.FitRight("✗ "+m.editErr, valueW)))
			}
			continue
		}
		mark := " "
		if r, ok := issues[paramTokenIdx(blk, i)]; ok {
			mark = kit.Mark(issueTone(r.Level))
		}
		lines = append(lines, paramRow(t, keyW, valueW, w, m.paneRight && cur && !m.adding, mark))
		if cur {
			lines = append(lines, m.cursorNote()...)
		}
	}
	if len(tokens) == 0 {
		text := "no parameters"
		if m.paneRight && !m.adding {
			text += " · press a to add one"
		}
		lines = append(lines, kit.Empty(kit.FitRight(text, w-2-kit.RightMargin)))
	}
	lines = append(lines, m.params.Footer()...)
	if m.adding {
		lines = append(lines, "")
		lines = append(lines, strings.Split(m.form.View(), "\n")...)
	}
	return lines
}

// paramRow draws one parameter or comment line: the key in its column, the
// value and its trailing comment, then the finding mark.
func paramRow(t config.Token, keyW, valueW, w int, sel bool, mark string) string {
	if t.Type == config.COMMENT {
		text := kit.Pad(kit.FitRight(strings.TrimSpace(kit.StripControl(t.Raw)), keyW+2+valueW), keyW+2+valueW)
		if sel {
			return kit.Row(text+" "+mark, w, true)
		}
		return "  " + commentedStyle.Render(text) + " " + mark
	}
	key := kit.Pad(kit.FitRight(t.Key, keyW), keyW)
	value, comment := paramValueParts(t, valueW)
	pad := strings.Repeat(" ", max(valueW-kit.Width(value+comment), 0))
	if sel {
		return kit.Row(key+"  "+value+comment+pad+" "+mark, w, true)
	}
	return "  " + paramKeyStyle.Render(key) + "  " + nameStyle.Render(value) + commentedStyle.Render(comment) + pad + " " + mark
}

// paramValueParts fits a parameter's value, then as much of its trailing
// comment as is left of a w columns wide window.
func paramValueParts(t config.Token, w int) (value, comment string) {
	value = kit.FitRight(t.Value, w)
	if room := w - kit.Width(value); t.Comment != "" && room > 3 {
		comment = kit.FitRight(t.Comment, room)
	}
	return value, comment
}

// cursorNote is the finding on the line the cursor is on, shown under it
// while the Parameters pane has the keys.
func (m configModel) cursorNote() []string {
	if !m.paneRight || m.adding || m.edit == editValue || !m.hasBlock() {
		if m.edit == editValue && m.editErr != "" {
			return []string{""}
		}
		return nil
	}
	blk := &m.cfg.Blocks[m.block]
	r, ok := m.issuesIn(blk)[paramTokenIdx(blk, m.params.Cursor())]
	if !ok {
		return nil
	}
	return issueNote(r.Level, r.Message, m.paramsWidth(), 2)
}

// headerNote is the finding on the selected block's own Host or Match line,
// which the Parameters pane does not list.
func (m configModel) headerNote(w int) []string {
	if m.cfg == nil || !m.hasBlock() {
		return nil
	}
	blk := &m.cfg.Blocks[m.block]
	if r, ok := headerIssue(blk, m.issuesIn(blk)); ok {
		return issueNote(r.Level, r.Message, w, 2)
	}
	return nil
}

// globalNote describes findings on lines before the first Host, which have no
// row in either pane.
func (m configModel) globalNote() string {
	if m.cfg == nil {
		return ""
	}
	issues := m.issuesIn(&m.cfg.Global)
	if len(issues) == 0 {
		return ""
	}
	first := -1
	for idx := range issues {
		if first < 0 || idx < first {
			first = idx
		}
	}
	text := "before the first Host: " + issues[first].Message
	if len(issues) > 1 {
		text += fmt.Sprintf(" (+%d more)", len(issues)-1)
	}
	return issueNote(issues[first].Level, text, m.width, 1)[0]
}

// issueNote is a finding as lines w wide, its mark first, wrapped to at most
// n lines.
func issueNote(level config.ValidationLevel, text string, w, n int) []string {
	tone := issueTone(level)
	tw := max(w-2-3-kit.RightMargin, 10)
	lines := kit.Wrap(kit.StripControl(text), tw)
	if len(lines) > n {
		lines = lines[:n]
		lines[n-1] = kit.FitRight(lines[n-1]+" …", tw)
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		lead := "  " + kit.Mark(tone) + "  "
		if i > 0 {
			lead = "     "
		}
		out[i] = lead + kit.Toned(tone, l)
	}
	return out
}

// inputView is the field open in a row, w cells wide.
func (m configModel) inputView(w int) string {
	return kit.InputView(m.input, m.inputOff, w)
}

// ── summary ───────────────────────────────────────────────────────────────────

// summary is the file, whether it has unsaved edits and the finding counts,
// shortened to what the header has room for.
func (m configModel) summary() string {
	if m.cfg == nil {
		return ""
	}
	var errs, warns int
	for _, r := range m.issues {
		if r.Level == config.LevelError {
			errs++
		} else {
			warns++
		}
	}
	unsaved := ""
	if m.cfg.Modified {
		unsaved = kit.Warning("unsaved")
	}
	count := func(t kit.Tone, n int, sep string) string {
		if n == 0 {
			return ""
		}
		icon := map[kit.Tone]string{kit.ToneDanger: "✗", kit.ToneWarning: "⚠"}[t]
		return kit.Toned(t, fmt.Sprintf("%s%s%d", icon, sep, n))
	}
	long := joinParts(kit.Faint(" · "), unsaved, count(kit.ToneDanger, errs, " "), count(kit.ToneWarning, warns, " "))
	short := joinParts(" ", unsaved, count(kit.ToneDanger, errs, ""), count(kit.ToneWarning, warns, ""))
	worst := count(kit.ToneDanger, errs, "")
	if worst == "" {
		worst = count(kit.ToneWarning, warns, "")
	}

	room := summaryRoom(m.width)
	var cands []string
	pathRoom := room
	if long != "" {
		pathRoom -= kit.Width(long) + 3
	}
	if pathRoom >= 12 {
		path := kit.Faint(kit.FitLeft(kit.DisplayPath(kit.StripControl(m.cfg.Path)), pathRoom))
		cands = append(cands, joinParts(kit.Faint(" · "), path, long))
	}
	cands = append(cands, long, short, joinParts(" ", unsaved, worst), unsaved)
	for _, c := range cands {
		if kit.Width(c) <= room {
			return c
		}
	}
	return ""
}

func joinParts(sep string, parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, sep)
}
