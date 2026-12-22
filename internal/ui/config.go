package ui

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// configModel is the ssh_config editor: the Hosts pane lists the blocks, the
// Parameters pane the lines of the selected one. Edits stay in memory until s
// saves them; the root asks before quitting with unsaved edits.
type configModel struct {
	width, height int
	cfg           *config.Config
	cfgErr        error // why a config that is there could not be read
	sshDir        string
	historyDir    string // where saves keep history copies of the config
	clip          app.ClipboardKind

	block     int      // the selected block, an index into cfg.Blocks
	hosts     kit.List // the listed blocks, plus the row of a host being added
	params    kit.List // the selected block's parameter and comment lines
	paneRight bool     // the Parameters pane has the keys
	filter    kit.Filter

	// issues are the validator's findings for the config as it stands now;
	// stats answers their file checks until the config is reloaded.
	issues []config.ValidationResult
	stats  *app.StatCache

	// edit is the field open in a row: a new host, a copy, a rename or a
	// value. input is that field, inputOff its horizontal scroll and
	// editFrom what it held when it opened.
	edit     editKind
	input    textinput.Model
	inputOff int
	editFrom string
	editErr  string

	// adding is set while form, the new-parameter form, is open.
	adding bool
	form   kit.Form
}

// editKind says what the field open in a row does.
type editKind int

const (
	editNone editKind = iota
	editAddHost
	editCopyHost
	editRename
	editValue
)

func newConfigModel(cfg *config.Config, sshDir, historyDir string) configModel {
	return newConfigModelWith(cfg, sshDir, historyDir, nil)
}

// newConfigModelWith starts from stats, the file checks a reload already made
// for cfg, so validating it here does not touch the disk; nil starts empty.
func newConfigModelWith(cfg *config.Config, sshDir, historyDir string, stats *app.StatCache) configModel {
	in := textinput.New()
	in.Prompt = ""
	m := configModel{
		cfg:        cfg,
		sshDir:     sshDir,
		historyDir: historyDir,
		hosts:      kit.NewList(0),
		params:     kit.NewList(0),
		filter:     kit.NewFilter("host, HostName or User"),
		input:      in,
		stats:      cmp.Or(stats, &app.StatCache{}),
	}
	return m.validated().layout()
}

// validated refreshes the validator findings for the current config.
func (m configModel) validated() configModel {
	m.issues = app.ValidateConfig(m.cfg, m.stats)
	return m
}

func validateParamKey(key string) error {
	if key == "" || strings.ContainsAny(key, " \t") {
		return fmt.Errorf("key must be a single word (e.g. IdentityFile)")
	}
	if config.IsBlockKeyword(key) {
		return fmt.Errorf("%s starts a new block; add it with a in the Hosts pane", key)
	}
	return nil
}

// The answers to the editor's questions and the result of creating the config.
type (
	configDeleteBlockMsg struct{ idx int }
	configDeleteParamMsg struct{ block, param int }

	// configMadeMsg is the result of creating the config with a.
	configMadeMsg struct {
		cfg *config.Config
		err error
	}
)

// ── update ────────────────────────────────────────────────────────────────────

func (m configModel) update(msg tea.Msg) (configModel, tea.Cmd) {
	before, shown, blocks := m.block, m.cfg != nil && m.hasBlock(), m.cfgBlocks()
	m, cmd := m.dispatch(msg)
	if _, ok := msg.(tea.KeyMsg); ok && m.cfg != nil {
		m = m.validated()
		if !m.capturing() && !m.hasBlock() {
			// An edit can take the selected block out of the filter; the
			// Parameters pane must not keep acting on a block it no longer shows.
			if shown && m.block == before && m.cfgBlocks() == blocks {
				cmd = tea.Batch(cmd, showStatus(statusNotice,
					hostName(&m.cfg.Blocks[before])+" no longer matches the filter"))
			}
			m.paneRight = false
			m.params = m.params.Select(0)
		}
	}
	return m.layout(), cmd
}

func (m configModel) cfgBlocks() int {
	if m.cfg == nil {
		return 0
	}
	return len(m.cfg.Blocks)
}

func (m configModel) dispatch(msg tea.Msg) (configModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		return m.key(msg)
	case configMadeMsg:
		switch {
		case errors.Is(msg.err, fs.ErrExist):
			return m, tea.Batch(showStatus(statusNotice,
				kit.DisplayPath(m.configPath())+" appeared since keyward last looked; reading it"), reloadCmd())
		case msg.err != nil:
			return m, showStatus(statusError, "cannot create the config: "+msg.err.Error())
		}
		m = m.withConfig(msg.cfg, nil)
		cfg := msg.cfg
		return m, tea.Batch(func() tea.Msg { return configCreatedMsg{cfg: cfg} },
			showStatus(statusSuccess, "created "+kit.DisplayPath(cfg.Path)))
	case configDeleteBlockMsg:
		if m.cfg != nil && config.RemoveBlock(m.cfg, msg.idx) {
			m.block = min(m.block, max(len(m.cfg.Blocks)-1, 0))
			m.params = m.params.Select(0)
			m = m.validated()
		}
	case configDeleteParamMsg:
		if m.cfg != nil && msg.block < len(m.cfg.Blocks) {
			blk := &m.cfg.Blocks[msg.block]
			if idx := paramTokenIdx(blk, msg.param); idx >= 0 {
				config.RemoveParamAt(blk, idx)
				m.cfg.Modified = true
				m = m.validated()
			}
		}
	}
	return m, nil
}

func (m configModel) key(km tea.KeyMsg) (configModel, tea.Cmd) {
	switch {
	case m.cfg == nil:
		if kit.KeyAdd.Is(km) && m.cfgErr == nil {
			return m, m.createCmd()
		}
		return m, nil
	case m.filter.Typing():
		var changed bool
		if m.filter, changed = m.filter.Update(km, m.width-1); changed {
			// The selection stays on its block while that block still matches.
			if vis := m.visibleBlocks(); len(vis) > 0 && m.blockPos() < 0 {
				m = m.selectBlock(vis[0])
			}
		}
		return m, nil
	case m.adding:
		return m.formKey(km)
	case m.edit != editNone:
		return m.editKey(km)
	case m.paneRight && m.hasBlock():
		return m.paramsKey(km)
	}
	return m.hostsKey(km)
}

func (m configModel) hostsKey(km tea.KeyMsg) (configModel, tea.Cmd) {
	if l, ok := m.hosts.Update(km); ok {
		m.hosts = l
		if vis := m.visibleBlocks(); l.Cursor() < len(vis) {
			m = m.selectBlock(vis[l.Cursor()])
		}
		return m, nil
	}
	has := m.hasBlock()
	switch {
	case kit.KeyOpen.Is(km):
		m.paneRight = has
	case kit.KeyBack.Is(km):
		if m.filter.Query() != "" {
			m.filter = m.filter.Clear()
		}
	case kit.KeyFilter.Is(km):
		m.filter = m.filter.Open()
	case kit.KeySave.Is(km):
		return m.save()
	case kit.KeyAdd.Is(km):
		return m.openEdit(editAddHost, ""), nil
	case !has:
		return m, nil
	case kit.KeyDuplicate.Is(km):
		// A Match condition with "-copy" appended is a different condition,
		// not a recognisable name.
		blk := m.cfg.Blocks[m.block]
		name := blk.Pattern + "-copy"
		if blk.IsMatch {
			name = blk.Pattern
		}
		return m.openEdit(editCopyHost, name), nil
	case kit.KeyAct.Is(km):
		return m.openEdit(editRename, m.cfg.Blocks[m.block].Pattern), nil
	case kit.KeyMoveItem.Is(km):
		if m.filter.Query() != "" {
			return m, showStatus(statusNotice, "clear the filter (esc) to reorder hosts")
		}
		to := m.block + 1
		if kit.KeyItemUp.Is(km) {
			to = m.block - 1
		}
		if to >= 0 && to < len(m.cfg.Blocks) {
			config.MoveBlock(m.cfg, m.block, to)
			m.block = to
		}
	case kit.KeyDelete.Is(km):
		idx := m.block
		return m, askConfirm("delete "+m.hostLabel(idx)+"?", "delete",
			func() tea.Msg { return configDeleteBlockMsg{idx} })
	case kit.KeyCopy.Is(km):
		blk := m.cfg.Blocks[m.block]
		return m, m.copyCmd(blockText(blk), hostName(&blk))
	}
	return m, nil
}

func (m configModel) paramsKey(km tea.KeyMsg) (configModel, tea.Cmd) {
	if l, ok := m.params.Update(km); ok {
		m.params = l
		return m, nil
	}
	blk := &m.cfg.Blocks[m.block]
	idx := paramTokenIdx(blk, m.params.Cursor())
	var tok config.Token
	if idx >= 0 {
		tok = blk.Tokens[idx]
	}
	switch {
	case kit.KeyBack.Is(km):
		m.paneRight = false
	case kit.KeySave.Is(km):
		return m.save()
	case kit.KeyAdd.Is(km):
		return m.openForm(), nil
	case idx < 0:
		return m, nil
	case kit.KeyEdit.Is(km):
		if tok.Type != config.PARAM {
			return m, showStatus(statusNotice, "a comment has no value to edit; t turns a commented-out parameter back on")
		}
		return m.openEdit(editValue, tok.Value), nil
	case kit.KeyToggle.Is(km):
		if !config.ToggleAt(blk, idx) {
			return m, showStatus(statusNotice,
				"this comment does not start with a known ssh_config keyword, so it stays a comment")
		}
		m.cfg.Modified = true
	case kit.KeyDelete.Is(km):
		b, p := m.block, m.params.Cursor()
		return m, askConfirm("delete "+paramLabel(tok)+"?", "delete",
			func() tea.Msg { return configDeleteParamMsg{b, p} })
	case kit.KeyCopy.Is(km):
		if tok.Type != config.PARAM {
			return m, showStatus(statusNotice, "a comment has no value to copy")
		}
		return m, m.copyCmd(tok.Value, "value of "+kit.StripControl(tok.Key))
	}
	return m, nil
}

// selectBlock moves the selection to block i, the Parameters pane back to
// its first line when that is another block.
func (m configModel) selectBlock(i int) configModel {
	if i != m.block {
		m.block = i
		m.params = m.params.Select(0)
	}
	return m
}

// ── operations ────────────────────────────────────────────────────────────────

// save asks before writing, so a stray s changes nothing; the root does the
// writing, for every save there is.
func (m configModel) save() (configModel, tea.Cmd) {
	if !m.cfg.Modified {
		return m, showStatus(statusNotice, "nothing to save")
	}
	return m, askConfirm("save "+kit.DisplayPath(kit.StripControl(m.cfg.Path))+"?", "save", saveConfigThen(nil))
}

func (m configModel) createCmd() tea.Cmd {
	dir := m.sshDir
	return runBusy("creating the config", func() tea.Msg {
		c, err := app.CreateConfig(dir)
		return configMadeMsg{cfg: c, err: err}
	})
}

// copyCmd asks the root to put text on the clipboard, or says why it cannot.
func (m configModel) copyCmd(text, what string) tea.Cmd {
	if m.clip == app.ClipboardNone {
		return showStatus(statusNotice, app.ErrNoClipboard.Error())
	}
	return func() tea.Msg { return copyMsg{text: text, what: what} }
}

// blockText is a block as the file has it, for the clipboard.
func blockText(b config.Block) string {
	text := strings.ReplaceAll(string(config.Serialize(&config.Config{Blocks: []config.Block{b}})), "\r\n", "\n")
	lines := strings.Split(strings.Trim(text, "\n"), "\n")
	for i, l := range lines {
		lines[i] = kit.StripControl(l)
	}
	return strings.Join(lines, "\n") + "\n"
}

// hostLabel names block i in a question: the keyword and pattern, plus what
// tells it from another block with the same pattern.
func (m configModel) hostLabel(i int) string {
	b := &m.cfg.Blocks[i]
	label := "host " + kit.StripControl(b.Pattern)
	if b.IsMatch {
		label = hostName(b)
	}
	if m.sharedPatterns()[b.Pattern] > 1 {
		if h := blockHint(b); h != "" {
			label += " (" + kit.FitRight(kit.StripControl(h), 40) + ")"
		}
	}
	return label
}

// paramLabel names a parameter line in a question.
func paramLabel(t config.Token) string {
	if t.Type != config.PARAM {
		return "this comment"
	}
	return kit.StripControl(t.Key) + " " + kit.FitRight(kit.StripControl(t.Value), 40)
}

// ── what the panes list ───────────────────────────────────────────────────────

// visibleBlocks returns the indices of the blocks the Hosts pane lists: all of
// them, or those matching the filter.
func (m configModel) visibleBlocks() []int {
	if m.cfg == nil {
		return nil
	}
	out := make([]int, 0, len(m.cfg.Blocks))
	query := strings.TrimSpace(m.filter.Query())
	if query == "" {
		for i := range m.cfg.Blocks {
			out = append(out, i)
		}
		return out
	}
	matched := map[*config.Block]bool{}
	for _, b := range config.Search(m.cfg, query) {
		matched[b] = true
	}
	for i := range m.cfg.Blocks {
		if matched[&m.cfg.Blocks[i]] {
			out = append(out, i)
		}
	}
	return out
}

// blockPos is the selected block's position in the listed blocks, or -1 when
// the filter hides it or there are none.
func (m configModel) blockPos() int {
	for pos, idx := range m.visibleBlocks() {
		if idx == m.block {
			return pos
		}
	}
	return -1
}

// hasBlock reports whether a listed block is selected.
func (m configModel) hasBlock() bool { return m.blockPos() >= 0 }

// sharedPatterns counts the blocks per pattern.
func (m configModel) sharedPatterns() map[string]int {
	shared := map[string]int{}
	for _, b := range m.cfg.Blocks {
		shared[b.Pattern]++
	}
	return shared
}

// hostName is how a block is named on screen: its pattern, with the keyword
// for a Match block.
func hostName(b *config.Block) string {
	if b.IsMatch {
		return "Match " + kit.StripControl(b.Pattern)
	}
	return kit.StripControl(b.Pattern)
}

// blockHint is what tells a block from another with the same pattern: its
// HostName, or else its first parameter.
func blockHint(b *config.Block) string {
	if v, ok := config.GetParam(b, "HostName"); ok {
		return v[0]
	}
	for _, t := range b.Tokens {
		if t.Type == config.PARAM {
			return t.Key + " " + t.Value
		}
	}
	return ""
}

// issuesIn returns the findings for block b keyed by token index, keeping the
// most severe one per line.
func (m configModel) issuesIn(b *config.Block) map[int]config.ValidationResult {
	var out map[int]config.ValidationResult
	for _, r := range m.issues {
		if r.Block != b {
			continue
		}
		if cur, ok := out[r.TokenIdx]; ok && cur.Level >= r.Level {
			continue
		}
		if out == nil {
			out = map[int]config.ValidationResult{}
		}
		out[r.TokenIdx] = r
	}
	return out
}

// headerIssue returns a finding on the block's own Host/Match line, which the
// Parameters pane does not list.
func headerIssue(b *config.Block, issues map[int]config.ValidationResult) (config.ValidationResult, bool) {
	for i, t := range b.Tokens {
		if t.Type == config.HOST || t.Type == config.MATCH {
			r, ok := issues[i]
			return r, ok
		}
	}
	return config.ValidationResult{}, false
}

// paramTokenIdx returns the index in blk.Tokens of the cursor-th listed
// (PARAM or COMMENT) token, or -1.
func paramTokenIdx(blk *config.Block, cursor int) int {
	count := 0
	for i, t := range blk.Tokens {
		if t.Type == config.PARAM || t.Type == config.COMMENT {
			if count == cursor {
				return i
			}
			count++
		}
	}
	return -1
}

func paramTokens(b config.Block) []config.Token {
	var out []config.Token
	for _, t := range b.Tokens {
		if t.Type == config.PARAM || t.Type == config.COMMENT {
			out = append(out, t)
		}
	}
	return out
}

// withConfig swaps in a freshly loaded config. The selection stays on the
// same block, found by its pattern, even when blocks were added above it.
func (m configModel) withConfig(cfg *config.Config, stats *app.StatCache) configModel {
	id, had := blockID{}, m.cfg != nil && m.block < len(m.cfg.Blocks)
	if had {
		id = idOf(m.cfg, m.block)
	}
	m.cfg = cfg
	m.stats = cmp.Or(stats, &app.StatCache{})
	m.edit, m.adding = editNone, false
	switch i := findBlock(cfg, id); {
	case cfg == nil || len(cfg.Blocks) == 0:
		m.block, m.paneRight = 0, false
		m.params = m.params.Select(0)
	case had && i >= 0:
		m.block = i
	default:
		m.block = min(m.block, len(cfg.Blocks)-1)
		m.params = m.params.Select(0)
	}
	return m.validated().layout()
}

// blockID tells a block from the others across a reload: its pattern and
// what tells it from blocks with the same pattern (blockHint), then which of
// the blocks alike it is.
type blockID struct {
	match         bool
	pattern, hint string
	nth, nthHint  int // among the blocks with this pattern; with this hint too
}

func idOf(cfg *config.Config, i int) blockID {
	b := &cfg.Blocks[i]
	id := blockID{match: b.IsMatch, pattern: b.Pattern, hint: blockHint(b)}
	for j := range cfg.Blocks[:i] {
		if o := &cfg.Blocks[j]; o.IsMatch == id.match && o.Pattern == id.pattern {
			id.nth++
			if blockHint(o) == id.hint {
				id.nthHint++
			}
		}
	}
	return id
}

// findBlock is the index of the block id names in cfg, or -1: the same
// pattern and hint first, else the same pattern at the same place among its
// namesakes.
func findBlock(cfg *config.Config, id blockID) int {
	if cfg == nil {
		return -1
	}
	byHint, byPattern := -1, -1
	n, nh := 0, 0
	for i := range cfg.Blocks {
		b := &cfg.Blocks[i]
		if b.IsMatch != id.match || b.Pattern != id.pattern {
			continue
		}
		if n == id.nth {
			byPattern = i
		}
		n++
		if blockHint(b) == id.hint {
			if nh == id.nthHint && byHint < 0 {
				byHint = i
			}
			nh++
		}
	}
	if byHint >= 0 {
		return byHint
	}
	return byPattern
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m configModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	return m.layout()
}

func (m configModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	return m.update(msg)
}

func (m configModel) bindings() []key.Binding {
	switch {
	case m.cfg == nil && m.cfgErr != nil:
		return nil
	case m.cfg == nil:
		return []key.Binding{kit.KeyAdd.Bind("create config")}
	case m.filter.Typing():
		return m.filter.Keys()
	case m.adding:
		return m.form.Keys()
	case m.edit != editNone:
		verb := map[editKind]string{editAddHost: "add host", editCopyHost: "duplicate", editRename: "rename", editValue: "set value"}
		return []key.Binding{kit.KeySubmit.Bind(verb[m.edit]), kit.KeyCancel.Bind("cancel")}
	case m.paneRight:
		return m.paramsBindings()
	}
	return m.hostsBindings()
}

func (m configModel) hostsBindings() []key.Binding {
	b := []key.Binding{kit.KeyMove.Bind("move"), kit.KeyOpen.Bind("params"), kit.KeyFilter.Bind("filter"),
		kit.KeyAdd.Bind("add host"), kit.KeySave.Bind("save")}
	if m.hasBlock() {
		b = append(b, kit.KeyDelete.Bind("delete"), kit.KeyAct.Bind("rename"), kit.KeyDuplicate.Bind("duplicate"),
			kit.KeyMoveItem.Bind("move host"))
		if m.clip != app.ClipboardNone {
			b = append(b, kit.KeyCopy.Bind("copy host"))
		}
	}
	if m.filter.Query() != "" {
		b = append(b, kit.KeyBack.Bind("clear filter"))
	}
	return b
}

func (m configModel) paramsBindings() []key.Binding {
	b := []key.Binding{kit.KeyMove.Bind("move"), kit.KeyAdd.Bind("add")}
	if m.params.Len() > 0 {
		b = append(b, kit.KeyEdit.Bind("edit"), kit.KeyToggle.Bind("toggle"), kit.KeyDelete.Bind("delete"))
	}
	b = append(b, kit.KeySave.Bind("save"), kit.KeyBack.Bind("hosts"))
	if m.params.Len() > 0 && m.clip != app.ClipboardNone {
		b = append(b, kit.KeyCopy.Bind("copy value"))
	}
	return b
}

// helpBindings adds the list keys to what the hints show.
func (m configModel) helpBindings() []key.Binding {
	if m.cfg == nil || m.capturing() {
		return m.bindings()
	}
	return append(kit.ListKeys(), m.bindings()[1:]...)
}

func (m configModel) capturing() bool {
	return m.filter.Typing() || m.adding || m.edit != editNone
}

func (m configModel) inputLine(w int) string {
	if m.cfg == nil {
		return ""
	}
	return m.filter.Line(w)
}

// refresh takes the config as the root has it: the same one with the
// selection kept, or a new one after the SSH directory changed.
func (m configModel) refresh(d *appData) screen {
	m.clip, m.cfgErr = d.clip, d.cfgErr
	switch {
	case d.sshDir != m.sshDir:
		n := newConfigModelWith(d.cfg, d.sshDir, d.historyDir, d.cfgStats)
		n.width, n.height, n.clip, n.cfgErr = m.width, m.height, d.clip, d.cfgErr
		return n.layout()
	case d.cfg != m.cfg:
		return m.withConfig(d.cfg, d.cfgStats)
	}
	return m
}

// configPath is where the config is, or would be created.
func (m configModel) configPath() string {
	if m.cfg != nil {
		return m.cfg.Path
	}
	return filepath.Join(m.sshDir, "config")
}
