package ui

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// configModel renders the SSH config editor.
// Left pane: block list. Right pane: selected block's tokens.
type configModel struct {
	width, height int
	cfg           *config.Config
	sshDir        string
	historyDir    string // where saves keep history copies of the config

	blockCursor int  // selected block index in cfg.Blocks
	paramCursor int  // selected token index in visible paramTokens list
	paneRight   bool // focus is on the right pane (token list)

	// first visible row of each pane; see scrollOffset
	blockOffset int
	paramOffset int

	// inline value editing
	editing   bool
	editInput textinput.Model
	editErr   string

	// adding a new host block (left pane)
	addingBlock   bool
	addBlockInput textinput.Model

	// renaming an existing host block (left pane)
	renamingBlock bool
	renameInput   textinput.Model

	// adding a new param (right pane)
	addingParam    bool
	addParamFocus  int // 0 = key, 1 = value
	addParamInputs [2]textinput.Model
	addParamErr    string

	// issues are the validator's findings for the config as it stands now;
	// stats answers their file checks until the config is reloaded.
	issues []config.ValidationResult
	stats  *app.StatCache

	// Host filter (left pane): filterInput is open while filtering; filter is
	// the query in effect and stays after enter.
	filtering   bool
	filterInput textinput.Model
	filterOff   int
	filter      string

	// duplicating is set while the add-host input names a copy of the selected
	// block instead of an empty one.
	duplicating bool
}

func newConfigModel(cfg *config.Config, sshDir, historyDir string) configModel {
	edit := textinput.New()
	edit.Prompt = ""
	edit.CharLimit = 512

	// add-host / rename: mint accent bar on the left, no "> " prompt, no bg fill.
	addBlock := textinput.New()
	addBlock.Prompt = ""
	addBlock.Placeholder = "host pattern (e.g. myserv)"
	addBlock.CharLimit = 128

	rename := textinput.New()
	rename.Prompt = ""
	rename.CharLimit = 128

	addKey := textinput.New()
	addKey.Prompt = ""
	addKey.Placeholder = "key (e.g. IdentityFile)"
	addKey.CharLimit = 64

	addVal := textinput.New()
	addVal.Prompt = ""
	addVal.Placeholder = "value"
	addVal.CharLimit = 256

	filter := textinput.New()
	filter.Prompt = ""
	filter.Placeholder = "host, HostName or User"
	filter.CharLimit = 128

	m := configModel{
		cfg:            cfg,
		sshDir:         sshDir,
		historyDir:     historyDir,
		editInput:      edit,
		addBlockInput:  addBlock,
		renameInput:    rename,
		addParamInputs: [2]textinput.Model{addKey, addVal},
		filterInput:    filter,
		stats:          &app.StatCache{},
	}
	return m.validated()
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
		return fmt.Errorf("%s starts a new block; add it with 'a' in the Hosts pane", key)
	}
	return nil
}

// isBusy returns true when a text input inside the config editor has focus.
// The root model uses this to keep tab for the input while editing.
func (m configModel) isBusy() bool {
	return m.editing || m.addingBlock || m.renamingBlock || m.addingParam || m.filtering
}

// ── update ────────────────────────────────────────────────────────────────────

func (m configModel) update(msg tea.Msg) (configModel, tea.Cmd) {
	before, shown, blocks := m.blockCursor, m.cfg != nil && m.hasBlock(), m.cfgBlocks()
	m, cmd := m.dispatch(msg)
	if _, ok := msg.(tea.KeyMsg); ok {
		m = m.validated()
		if m.cfg != nil && !m.inputOpen() && !m.hasBlock() {
			// An edit can take the selected block out of the filter; the
			// Parameters pane must not keep acting on a block it no longer shows.
			if shown && m.blockCursor == before && m.cfgBlocks() == blocks {
				cmd = tea.Batch(cmd, showStatus(statusNotice,
					kit.StripControl(m.cfg.Blocks[before].Pattern)+" no longer matches the filter"))
			}
			m.paneRight = false
			m.paramCursor = 0
			m = m.keepCursorVisible()
		}
	}
	return m, cmd
}

func (m configModel) cfgBlocks() int {
	if m.cfg == nil {
		return 0
	}
	return len(m.cfg.Blocks)
}

// inputOpen reports whether a field of the editor is taking the keys.
func (m configModel) inputOpen() bool {
	return m.editing || m.addingBlock || m.renamingBlock || m.addingParam || m.filtering
}

func (m configModel) dispatch(msg tea.Msg) (configModel, tea.Cmd) {
	if m.cfg == nil {
		if k, ok := msg.(tea.KeyMsg); ok {
			if k.String() == "n" {
				return m.createConfig()
			}
		}
		return m, nil
	}

	switch msg := msg.(type) {
	case tea.KeyMsg:
		if m.editing {
			return m.updateEdit(msg)
		}
		if m.addingBlock {
			return m.updateAddBlock(msg)
		}
		if m.renamingBlock {
			return m.updateRenameBlock(msg)
		}
		if m.addingParam {
			return m.updateAddParam(msg)
		}
		if m.filtering {
			return m.updateFilter(msg)
		}
		switch msg.String() {
		case "esc":
			if m.paneRight {
				m.paneRight = false
			} else if m.filter != "" {
				m.filter = ""
			}
		case "/":
			if !m.paneRight {
				m.filterInput.SetValue(m.filter)
				m.filterInput.CursorEnd()
				m.filterInput.Focus()
				m.filterOff = 0
				m.filtering = true
			}
		case "c":
			if !m.paneRight && m.hasBlock() {
				m.addBlockInput.Width = m.blockEditWidth()
				// A Match condition with "-copy" appended is a different
				// condition, not a recognisable name.
				blk := m.cfg.Blocks[m.blockCursor]
				name := blk.Pattern + "-copy"
				if blk.IsMatch {
					name = blk.Pattern
				}
				m.addBlockInput.SetValue(name)
				m.addBlockInput.CursorEnd()
				m.addBlockInput.Focus()
				m.addingBlock = true
				m.duplicating = true
			}
		case "J", "K":
			if !m.paneRight && m.hasBlock() {
				if m.filter != "" {
					return m, showStatus(statusNotice, "clear the filter (esc) to reorder hosts")
				}
				to := m.blockCursor + 1
				if msg.String() == "K" {
					to = m.blockCursor - 1
				}
				if to >= 0 && to < len(m.cfg.Blocks) {
					config.MoveBlock(m.cfg, m.blockCursor, to)
					m.blockCursor = to
				}
			}
		case "enter":
			if !m.paneRight && m.hasBlock() {
				m.paneRight = true
				m.paramCursor = 0
			}
		case "up", "k":
			if m.paneRight {
				m = m.moveParam(-1)
			} else {
				m = m.moveBlock(-1)
			}
		case "down", "j":
			if m.paneRight {
				m = m.moveParam(1)
			} else {
				m = m.moveBlock(1)
			}
		case "a":
			if !m.paneRight {
				m.addBlockInput.Width = m.blockEditWidth()
				m.addBlockInput.SetValue("")
				m.addBlockInput.Focus()
				m.addingBlock = true
				m.duplicating = false
			} else if m.hasBlock() {
				// Width before use so both inputs scroll inside a fixed window.
				m.addParamInputs[0].Width = m.addParamInputWidth()
				m.addParamInputs[1].Width = m.addParamInputWidth()
				m.addParamInputs[0].SetValue("")
				m.addParamInputs[1].SetValue("")
				m.addParamInputs[0].Focus()
				m.addParamInputs[1].Blur()
				m.addParamFocus = 0
				m.addingParam = true
			}
		case "r":
			if !m.paneRight && m.hasBlock() {
				// Width before SetValue so scroll offsets use the real window.
				m.renameInput.Width = m.blockEditWidth()
				m.renameInput.SetValue(m.cfg.Blocks[m.blockCursor].Pattern)
				m.renameInput.Focus()
				m.renamingBlock = true
			}
		case "e":
			if m.paneRight && m.hasBlock() {
				blk := &m.cfg.Blocks[m.blockCursor]
				tok := m.currentToken(blk)
				if tok != nil && tok.Type == config.PARAM {
					// Width must be set before SetValue so the input computes
					// its horizontal scroll offsets against the real window.
					m.editInput.Width = m.paramEditWidth()
					m.editInput.SetValue(tok.Value)
					m.editInput.Focus()
					m.editing = true
				}
			}
		case "t":
			if m.paneRight && m.hasBlock() {
				blk := &m.cfg.Blocks[m.blockCursor]
				if idx := paramTokenIdx(blk, m.paramCursor); idx >= 0 {
					if !config.ToggleAt(blk, idx) {
						return m, showStatus(statusNotice,
							"this comment does not start with a known ssh_config keyword, so it stays a comment")
					}
					m.cfg.Modified = true
				}
			}
		case "d":
			if !m.paneRight {
				if m.hasBlock() {
					idx := m.blockCursor
					return m, askConfirm("delete host "+kit.StripControl(m.cfg.Blocks[idx].Pattern)+"?", "delete",
						func() tea.Msg { return configDeleteBlockMsg{idx} })
				}
			} else if m.hasBlock() {
				blk, param := m.blockCursor, m.paramCursor
				return m, askConfirm("delete this parameter?", "delete",
					func() tea.Msg { return configDeleteParamMsg{blk, param} })
			}
		case "s":
			if m.cfg.Modified {
				return m.save(false)
			}
		}
	case configDeleteBlockMsg:
		if msg.idx < len(m.cfg.Blocks) {
			config.RemoveBlock(m.cfg, msg.idx)
			if m.blockCursor >= len(m.cfg.Blocks) && m.blockCursor > 0 {
				m.blockCursor--
			}
			m = m.keepCursorVisible()
			m.paramCursor = 0
		}
	case configDeleteParamMsg:
		if msg.block < len(m.cfg.Blocks) {
			blk := &m.cfg.Blocks[msg.block]
			if idx := paramTokenIdx(blk, msg.param); idx >= 0 {
				config.RemoveParamAt(blk, idx)
				m.cfg.Modified = true
				if m.paramCursor >= len(paramTokens(*blk)) && m.paramCursor > 0 {
					m.paramCursor--
				}
			}
		}
	case configOverwriteMsg:
		return m.save(true)
	}
	return m, nil
}

// The answers to the editor's questions, run when the user says yes.
type (
	configDeleteBlockMsg struct{ idx int }
	configDeleteParamMsg struct{ block, param int }
	configOverwriteMsg   struct{}
)

// save writes the config; a file changed on disk since it was loaded is
// written over only after the user says so.
func (m configModel) save(overwrite bool) (configModel, tea.Cmd) {
	err := app.SaveConfig(m.cfg, m.historyDir, overwrite)
	switch {
	case errors.Is(err, config.ErrChangedOnDisk):
		return m, askConfirm("the config changed on disk since it was loaded. Overwrite it with this version?",
			"overwrite", func() tea.Msg { return configOverwriteMsg{} })
	case errors.Is(err, config.ErrPruneFailed):
		cause := strings.TrimPrefix(err.Error(), config.ErrPruneFailed.Error()+": ")
		return m, tea.Batch(showStatus(statusNotice, "saved, but old config backups could not be removed: "+cause), reloadCmd())
	case err != nil:
		return m, showStatus(statusError, "save failed: "+err.Error())
	}
	return m, tea.Batch(showStatus(statusSuccess, "saved"), reloadCmd())
}

func (m configModel) updateEdit(msg tea.KeyMsg) (configModel, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.editing = false
		m.editErr = ""
		m.editInput.Blur()
		return m, nil
	case "enter":
		newVal := strings.TrimSpace(m.editInput.Value())
		blk := &m.cfg.Blocks[m.blockCursor]
		if idx := paramTokenIdx(blk, m.paramCursor); idx >= 0 {
			if err := config.ValidateParamValue(blk.Tokens[idx].Key, newVal); err != nil {
				m.editErr = err.Error()
				return m, nil
			}
			blk.Tokens[idx].Value = newVal
			blk.Tokens[idx].Raw = ""
			m.editErr = ""
		}
		m.cfg.Modified = true
		m.editing = false
		m.editInput.Blur()
		return m, nil
	}
	var cmd tea.Cmd
	// Keep the window width current (the pane may have been resized mid-edit)
	// so the input scrolls horizontally instead of overflowing the frame.
	m.editInput.Width = m.paramEditWidth()
	m.editInput, cmd = m.editInput.Update(msg)
	return m, cmd
}

func (m configModel) updateAddBlock(msg tea.KeyMsg) (configModel, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.addingBlock = false
		m.duplicating = false
		m.addBlockInput.Blur()
		return m, nil
	case "enter":
		pattern := strings.TrimSpace(m.addBlockInput.Value())
		if pattern == "" {
			return m, nil
		}
		if m.duplicating {
			config.DuplicateBlock(m.cfg, m.blockCursor, pattern)
			m.blockCursor++
		} else {
			config.AddBlock(m.cfg, pattern)
			m.blockCursor = len(m.cfg.Blocks) - 1
		}
		m.cfg.Modified = true
		m.paramCursor = 0
		// The new block must not appear hidden.
		if !m.hasBlock() {
			m.filter = ""
		}
		m.duplicating = false
		m.addingBlock = false
		m.addBlockInput.Blur()
		return m, nil
	}
	var cmd tea.Cmd
	// Keep the window width current so typing scrolls instead of overflowing.
	m.addBlockInput.Width = m.blockEditWidth()
	m.addBlockInput, cmd = m.addBlockInput.Update(msg)
	return m, cmd
}

func (m configModel) updateRenameBlock(msg tea.KeyMsg) (configModel, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.renamingBlock = false
		m.renameInput.Blur()
		return m, nil
	case "enter":
		pattern := strings.TrimSpace(m.renameInput.Value())
		if pattern == "" {
			return m, nil
		}
		blk := &m.cfg.Blocks[m.blockCursor]
		config.RenameHost(blk, pattern)
		m.cfg.Modified = true
		m.renamingBlock = false
		m.renameInput.Blur()
		return m, nil
	}
	var cmd tea.Cmd
	// Keep the window width current so typing scrolls instead of overflowing.
	m.renameInput.Width = m.blockEditWidth()
	m.renameInput, cmd = m.renameInput.Update(msg)
	return m, cmd
}

func (m configModel) updateAddParam(msg tea.KeyMsg) (configModel, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.addingParam = false
		m.addParamErr = ""
		m.addParamInputs[0].Blur()
		m.addParamInputs[1].Blur()
		return m, nil
	case "tab":
		m.addParamErr = ""
		m.addParamInputs[m.addParamFocus].Blur()
		m.addParamFocus = (m.addParamFocus + 1) % 2
		m.addParamInputs[m.addParamFocus].Focus()
		return m, nil
	case "enter":
		if m.addParamFocus == 0 {
			key := strings.TrimSpace(m.addParamInputs[0].Value())
			if err := validateParamKey(key); err != nil {
				m.addParamErr = err.Error()
				return m, nil
			}
			m.addParamErr = ""
			m.addParamInputs[0].Blur()
			m.addParamFocus = 1
			m.addParamInputs[1].Focus()
			if !config.IsValidSSHKeyword(key) {
				return m, showStatus(statusNotice, fmt.Sprintf(
					"%s is not a keyword Keyward knows; it will be added as written", key))
			}
			return m, nil
		}
		key := strings.TrimSpace(m.addParamInputs[0].Value())
		val := strings.TrimSpace(m.addParamInputs[1].Value())
		if err := validateParamKey(key); err != nil {
			m.addParamErr = err.Error()
			return m, nil
		}
		if err := config.ValidateParamValue(key, val); err != nil {
			m.addParamErr = err.Error()
			return m, nil
		}
		blk := &m.cfg.Blocks[m.blockCursor]
		config.AddParam(blk, key, val)
		m.cfg.Modified = true
		m.paramCursor = len(paramTokens(*blk)) - 1
		m.addingParam = false
		m.addParamInputs[0].Blur()
		m.addParamInputs[1].Blur()
		return m, nil
	}
	var cmd tea.Cmd
	// Keep the window width current so typing scrolls instead of overflowing.
	m.addParamInputs[m.addParamFocus].Width = m.addParamInputWidth()
	m.addParamInputs[m.addParamFocus], cmd = m.addParamInputs[m.addParamFocus].Update(msg)
	return m, cmd
}

func (m configModel) updateFilter(msg tea.KeyMsg) (configModel, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.filtering = false
		m.filter = ""
		m.filterInput.Blur()
		return m, nil
	case "enter":
		m.filtering = false
		m.filterInput.Blur()
		return m, nil
	}
	var cmd tea.Cmd
	m.filterInput, cmd = m.filterInput.Update(msg)
	m.filterOff = kit.InputOffset(m.filterOff, m.filterInput.Position(), len([]rune(m.filterInput.Value())), m.filterWidth())
	m.filter = strings.TrimSpace(m.filterInput.Value())
	m.paramCursor = 0
	return m.keepCursorVisible(), cmd
}

// visibleBlocks returns the indices of the blocks the Hosts pane lists: all of
// them, or those matching the filter.
func (m configModel) visibleBlocks() []int {
	out := make([]int, 0, len(m.cfg.Blocks))
	if m.filter == "" {
		for i := range m.cfg.Blocks {
			out = append(out, i)
		}
		return out
	}
	matched := map[*config.Block]bool{}
	for _, b := range config.Search(m.cfg, m.filter) {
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
		if idx == m.blockCursor {
			return pos
		}
	}
	return -1
}

// hasBlock reports whether a listed block is selected.
func (m configModel) hasBlock() bool { return m.blockPos() >= 0 }

// keepCursorVisible moves the selection to the first listed block when the
// filter hides the current one.
func (m configModel) keepCursorVisible() configModel {
	if vis := m.visibleBlocks(); len(vis) > 0 && m.blockPos() < 0 {
		m.blockCursor = vis[0]
	}
	return m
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

// cursorIssue returns the finding on the parameter under the cursor while the
// Parameters pane is focused.
func (m configModel) cursorIssue() (config.ValidationResult, bool) {
	if !m.paneRight || !m.hasBlock() {
		return config.ValidationResult{}, false
	}
	blk := &m.cfg.Blocks[m.blockCursor]
	r, ok := m.issuesIn(blk)[paramTokenIdx(blk, m.paramCursor)]
	return r, ok
}

// globalNote describes findings on lines before the first Host, which have no
// row in either pane.
func (m configModel) globalNote() string {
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
	note := "before the first Host: " + issues[first].Message
	if len(issues) > 1 {
		note += fmt.Sprintf(" (+%d more)", len(issues)-1)
	}
	return issueLine(issues[first].Level, note, m.width)
}

func issueMark(level config.ValidationLevel) string {
	if level == config.LevelError {
		return formErrorStyle.Render("✗")
	}
	return warnMsgStyle.Render("⚠")
}

// issueLine renders a finding as its own row, cut to width before styling.
func issueLine(level config.ValidationLevel, text string, width int) string {
	if level == config.LevelError {
		return formErrorStyle.Render(kit.FitRight("  ✗  "+text, width))
	}
	return warnMsgStyle.Render(kit.FitRight("  ⚠  "+text, width))
}

// issueSummary is the count of findings shown next to the file name.
func (m configModel) issueSummary() string {
	var errs, warns int
	for _, r := range m.issues {
		if r.Level == config.LevelError {
			errs++
		} else {
			warns++
		}
	}
	out := ""
	if errs > 0 {
		out += "  " + formErrorStyle.Render(fmt.Sprintf("✗ %d", errs))
	}
	if warns > 0 {
		out += "  " + warnMsgStyle.Render(fmt.Sprintf("⚠ %d", warns))
	}
	return out
}

func (m configModel) createConfig() (configModel, tea.Cmd) {
	cfgPath := filepath.Join(m.sshDir, "config")
	c, err := app.CreateConfig(m.sshDir)
	if err != nil {
		return m, showStatus(statusError, "cannot create the config: "+err.Error())
	}
	m.cfg = c
	created := m.cfg
	return m, tea.Batch(
		func() tea.Msg { return configCreatedMsg{cfg: created} },
		showStatus(statusSuccess, "created "+cfgPath),
	)
}

// configCreatedMsg hands a config created from the editor to the root model.
// The editor is rebuilt from the root's cfg on every visit, so without it the
// new config and any unsaved edits would be lost on the next tab switch.
type configCreatedMsg struct{ cfg *config.Config }

// blockRows is the number of host rows that fit under the file header (three
// rows) and the pane header (two), less one while the add-host input is open.
func (m configModel) blockRows() int {
	rows := max(m.height-5, 1)
	if m.addingBlock {
		rows--
	}
	if m.globalNote() != "" {
		rows--
	}
	return max(rows, 1)
}

// paramRows is the number of parameter rows that fit in the right pane, less
// two while the add-parameter inputs are open.
func (m configModel) paramRows() int {
	rows := max(m.height-5, 1)
	if m.addingParam {
		rows -= 2
	}
	if m.globalNote() != "" {
		rows--
	}
	if m.hasBlock() {
		blk := &m.cfg.Blocks[m.blockCursor]
		if _, ok := headerIssue(blk, m.issuesIn(blk)); ok {
			rows--
		}
	}
	if _, ok := m.cursorIssue(); ok {
		rows--
	}
	return max(rows, 1)
}

// syncScroll stores both panes' scroll windows for the current cursors.
func (m configModel) syncScroll() configModel {
	if m.cfg == nil {
		m.blockOffset, m.paramOffset = 0, 0
		return m
	}
	m.blockOffset = scrollOffset(m.blockOffset, max(m.blockPos(), 0), m.blockRows(), len(m.visibleBlocks()))
	params := 0
	if m.blockCursor < len(m.cfg.Blocks) {
		params = len(paramTokens(m.cfg.Blocks[m.blockCursor]))
	}
	m.paramOffset = scrollOffset(m.paramOffset, m.paramCursor, m.paramRows(), params)
	return m
}

// withConfig swaps in a freshly loaded config while keeping the editor's
// selection and status line, clamping the cursors to the new config.
func (m configModel) withConfig(cfg *config.Config) configModel {
	m.cfg = cfg
	m.stats = &app.StatCache{}
	if cfg == nil || len(cfg.Blocks) == 0 {
		m.blockCursor, m.paramCursor, m.paneRight = 0, 0, false
		return m.validated()
	}
	m.blockCursor = min(m.blockCursor, len(cfg.Blocks)-1)
	m = m.keepCursorVisible()
	if n := len(paramTokens(cfg.Blocks[m.blockCursor])); m.paramCursor >= n {
		m.paramCursor = max(n-1, 0)
	}
	return m.validated()
}

// ── navigation helpers ────────────────────────────────────────────────────────

func (m configModel) moveBlock(delta int) configModel {
	vis := m.visibleBlocks()
	n := len(vis)
	if n == 0 {
		return m
	}
	m.blockCursor = vis[(max(m.blockPos(), 0)+delta+n)%n]
	m.paramCursor = 0
	return m
}

func (m configModel) moveParam(delta int) configModel {
	if m.blockCursor >= len(m.cfg.Blocks) {
		return m
	}
	tokens := paramTokens(m.cfg.Blocks[m.blockCursor])
	n := len(tokens)
	if n == 0 {
		return m
	}
	m.paramCursor = (m.paramCursor + delta + n) % n
	return m
}

func (m configModel) currentToken(blk *config.Block) *config.Token {
	tokens := paramTokens(*blk)
	if m.paramCursor < len(tokens) {
		t := tokens[m.paramCursor]
		return &t
	}
	return nil
}

// paramTokenIdx returns the index in blk.Tokens of the cursor-th visible (PARAM or COMMENT) token.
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

// ── view ──────────────────────────────────────────────────────────────────────

func (m configModel) view() string {
	var sb strings.Builder

	if m.cfg == nil {
		cfgPath := filepath.Join(m.sshDir, "config")
		sb.WriteString(sectionHeaderStyle.Width(m.width).Render("SSH Config Editor") + "\n\n")
		sb.WriteString(dimStyle.Render("  No SSH config found at "+cfgPath) + "\n\n")
		sb.WriteString(dimStyle.Render("  n  create empty config file"))
		return sb.String()
	}

	unsaved := ""
	if m.cfg.Modified {
		unsaved = "  " + unsavedStyle.Render("[unsaved]")
	}
	tail := unsaved + m.issueSummary()
	path := kit.FitLeft(kit.StripControl(m.cfg.Path), m.width-4-len("SSH Config  ")-lipgloss.Width(tail))
	sb.WriteString(sectionHeaderStyle.Width(m.width).Render(
		"SSH Config  "+dimStyle.Render(path)+tail,
	) + "\n\n")
	if note := m.globalNote(); note != "" {
		sb.WriteString(note + "\n")
	}

	leftW, rightW := m.paneWidths()

	leftPane := m.renderBlocks(leftW)
	rightPane := m.renderParams(rightW)

	leftLines := strings.Split(strings.TrimSuffix(leftPane, "\n"), "\n")
	rightLines := strings.Split(strings.TrimSuffix(rightPane, "\n"), "\n")
	maxLines := len(leftLines)
	if len(rightLines) > maxLines {
		maxLines = len(rightLines)
	}
	sep := dimStyle.Render(" │ ")
	for i := 0; i < maxLines; i++ {
		l := ""
		if i < len(leftLines) {
			l = leftLines[i]
		}
		r := ""
		if i < len(rightLines) {
			r = rightLines[i]
		}
		if vis := lipgloss.Width(l); vis < leftW {
			l += strings.Repeat(" ", leftW-vis)
		}
		sb.WriteString(l + sep + r + "\n")
	}

	return sb.String()
}

// paneWidths returns the widths of the Hosts and Parameters panes.
func (m configModel) paneWidths() (leftW, rightW int) {
	leftW = (m.width - 3) * 3 / 10
	if leftW < 20 {
		leftW = 20
	}
	return leftW, m.width - leftW - 3
}

// wallBuffer keeps every input/value at least this many columns away from the
// right edge of the pane so nothing ever touches the frame.
const wallBuffer = 4

// paramValueWidth is the visible window for a parameter value, shared by the
// static row truncation and the edit input so the value column never moves
// and never overflows the frame. Layout: 1 (lead) + 20 (key) + 2 (gap) +
// value + wallBuffer = pane width.
func (m configModel) paramValueWidth() int {
	_, rightW := m.paneWidths()
	w := rightW - 23 - wallBuffer
	if w < 10 {
		w = 10
	}
	return w
}

// paramEditWidth is the edit-input window. The accent bar replaces the row's
// leading space rather than eating into the value column, so the edit input
// spans the full value window and the row ends where the static row ends.
func (m configModel) paramEditWidth() int {
	return m.paramValueWidth()
}

// addParamInputWidth sizes the add-param key/value inputs. Layout: 2 (accent
// gutter) + 7 (label) + 1 (gap) + input + wallBuffer = pane width.
func (m configModel) addParamInputWidth() int {
	_, rightW := m.paneWidths()
	w := rightW - 10 - wallBuffer
	if w < 10 {
		w = 10
	}
	return w
}

// blockNameWidth is the visible window for a host pattern in the Hosts pane.
// Layout: 2 (indent) + name + 2 (buffer to the pane divider) = pane width.
func (m configModel) blockNameWidth() int {
	leftW, _ := m.paneWidths()
	w := leftW - 4
	if w < 8 {
		w = 8
	}
	return w
}

// blockEditWidth is the rename/add input window: the accent bar takes its
// 2 columns out of the name window, so the row ends where a static row does.
func (m configModel) blockEditWidth() int {
	return m.blockNameWidth() - 2
}

func (m configModel) renderBlocks(width int) string {
	focused := !m.paneRight
	header := paneHeaderStyle.Width(width).Render("Hosts")
	if !focused {
		header = paneHeaderDimStyle.Width(width).Render("Hosts")
	}

	var sb strings.Builder
	sb.WriteString(header + "\n")

	vis := m.visibleBlocks()
	avail := m.blockRows()
	start := scrollOffset(m.blockOffset, max(m.blockPos(), 0), avail, len(vis))
	end := min(start+avail, len(vis))

	shared := map[string]int{}
	for _, b := range m.cfg.Blocks {
		shared[b.Pattern]++
	}

	for _, i := range vis[start:end] {
		b := m.cfg.Blocks[i]
		if m.renamingBlock && focused && i == m.blockCursor {
			// Rename in place: the mint accent bar stays but the bg fill drops,
			// and there is no "> " prompt. The bar takes the same 2 columns.
			m.renameInput.Width = m.blockEditWidth()
			sb.WriteString(rowGutter(true) + m.renameInput.View() + "\n")
		} else {
			// A block with findings carries a mark after its name.
			name, mark := kit.StripControl(b.Pattern), ""
			if issues := m.issuesIn(&m.cfg.Blocks[i]); len(issues) > 0 {
				level := config.LevelWarning
				for _, r := range issues {
					level = max(level, r.Level)
				}
				name, mark = kit.FitRight(name, m.blockNameWidth()-2), " "+issueMark(level)
			}
			name = kit.FitRight(name, m.blockNameWidth())
			// Blocks sharing a pattern look alike, so each shows what sets it
			// apart; without it reordering them changes nothing on screen.
			hint := ""
			if room := m.blockNameWidth() - len([]rune(name)) - len([]rune(mark)) - 2; shared[b.Pattern] > 1 && room >= 4 {
				if h := blockHint(&m.cfg.Blocks[i]); h != "" {
					hint = "  " + kit.FitRight(kit.StripControl(h), room)
				}
			}
			var row string
			switch {
			case focused && i == m.blockCursor && !m.addingBlock:
				// Selected while the Hosts pane is focused: bar + bright fill.
				// (While adding, no existing row is highlighted: only the new one.)
				// The mark sits inside the fill, in the fill's own colour.
				body := " " + name + hint
				if mark != "" {
					body += " !"
				}
				row = selAccentStyle.Render("▎") + activeBlockStyle.Width(width-1).Render(body)
			case i == m.blockCursor && !m.addingBlock:
				// Selected while the Params pane is focused: bar + bold name (the
				// anchor stays bright) while the rest of the Hosts list dims.
				row = selAccentStyle.Render("▎") + " " + nameStyle.Bold(true).Render(name) + dimStyle.Render(hint) + mark
			case focused:
				// Hosts pane focused: names are bright white.
				row = nameStyle.Render("  "+name) + dimStyle.Render(hint) + mark
			default:
				// Params pane focused: the unselected Hosts dim.
				row = dimStyle.Render("  "+name+hint) + mark
			}
			sb.WriteString(row + "\n")
		}
	}
	switch {
	case len(m.cfg.Blocks) == 0 && !m.addingBlock:
		sb.WriteString(dimStyle.Render(" (no hosts: press a to add)") + "\n")
	case len(vis) == 0:
		sb.WriteString(dimStyle.Render(" (no host matches)") + "\n")
	}

	if m.addingBlock {
		// The new row shows only the mint accent bar (no bg fill), so it's the
		// single highlighted row while typing the pattern.
		m.addBlockInput.Width = m.blockEditWidth()
		sb.WriteString(rowGutter(true) + m.addBlockInput.View() + "\n")
	}

	return sb.String()
}

// inputLine is the host filter field, or the note about a filter that is in
// effect. The root model shows it at the bottom, above the key hints.
// paramValueParts fits a parameter's value, then as much of its trailing
// comment as is left of a w columns wide window.
func paramValueParts(t config.Token, w int) (value, comment string) {
	value = kit.FitRight(t.Value, w)
	if room := w - len([]rune(value)); t.Comment != "" && room > 3 {
		comment = kit.FitRight(t.Comment, room)
	}
	return value, comment
}

func (m configModel) filterWidth() int { return max(m.width-5, 20) }

func (m configModel) inputLine(int) string {
	switch {
	case m.cfg == nil:
		return ""
	case m.filtering:
		return labelStyle.Render("/") + " " + kit.InputView(m.filterInput, m.filterOff, m.filterWidth())
	case m.filter != "":
		return filterNote(kit.StripControl(m.filter), m.width)
	}
	return ""
}

func (m configModel) renderParams(width int) string {
	focused := m.paneRight
	header := paneHeaderStyle.Width(width).Render("Parameters")
	if !focused {
		header = paneHeaderDimStyle.Width(width).Render("Parameters")
	}

	var sb strings.Builder
	sb.WriteString(header + "\n")

	if !m.hasBlock() {
		sb.WriteString(dimStyle.Render(" select a Host block") + "\n")
		return sb.String()
	}

	blk := m.cfg.Blocks[m.blockCursor]
	tokens := paramTokens(blk)
	issues := m.issuesIn(&m.cfg.Blocks[m.blockCursor])
	if r, ok := headerIssue(&blk, issues); ok {
		sb.WriteString(issueLine(r.Level, r.Message, width) + "\n")
	}

	avail := m.paramRows()
	start := scrollOffset(m.paramOffset, m.paramCursor, avail, len(tokens))
	end := start + avail
	if end > len(tokens) {
		end = len(tokens)
	}

	valueW := m.paramValueWidth()

	for i := start; i < end; i++ {
		t := tokens[i]
		// Key and value are free text off disk, like the comment rows below.
		t.Key, t.Value, t.Comment = kit.StripControl(t.Key), kit.StripControl(t.Value), kit.StripControl(t.Comment)
		value, comment := paramValueParts(t, valueW)
		isCursor := i == m.paramCursor
		isEditing := m.editing && isCursor
		issue, flagged := issues[paramTokenIdx(&blk, i)]

		var row string
		switch {
		case isEditing:
			// Edit in place: mint bar replaces the leading space, no "> " prompt,
			// no bg fill; the value input spans the full value window.
			m.editInput.Width = m.paramEditWidth()
			row = selAccentStyle.Render("▎") + fmt.Sprintf("%s  %s",
				editingParamStyle.Render(fmt.Sprintf("%-20s", t.Key)),
				m.editInput.View(),
			)
		case t.Type == config.COMMENT && focused && isCursor && !m.addingParam:
			// A comment row holds the cursor like any other ('t' toggles it back
			// into a live param), so it needs the same bar + fill.
			row = selAccentStyle.Render("▎") + activeParamStyle.Width(width-1).Render(kit.FitRight(kit.StripControl(t.Raw), width-1))
		case t.Type == config.COMMENT:
			row = fmt.Sprintf(" %s", commentedStyle.Render(kit.FitRight(kit.StripControl(t.Raw), width-1)))
		case focused && isCursor && !m.addingParam:
			// Selected while the Params pane is focused: bar + bright fill. The
			// bar shows only while Params is the active column: when focus is on
			// Hosts this row falls through to the plain bright style below.
			body := fmt.Sprintf("%-20s  %s", t.Key, value+comment)
			row = selAccentStyle.Render("▎") + activeParamStyle.Width(width-1).Render(body)
		default:
			// Every other param row: lavender key + bright value; no bar, no dim.
			row = fmt.Sprintf(" %s  %s",
				paramKeyStyle.Render(fmt.Sprintf("%-20s", t.Key)),
				nameStyle.Render(value)+commentedStyle.Render(comment),
			)
			// The mark trails the value, as it trails the name in the Hosts pane.
			if flagged {
				row += " " + issueMark(issue.Level)
			}
		}
		sb.WriteString(row + "\n")
		switch {
		case isEditing && m.editErr != "":
			sb.WriteString(formErrorStyle.Render("  ✗  "+m.editErr) + "\n")
		case flagged && focused && isCursor && !isEditing && !m.addingParam:
			sb.WriteString(issueLine(issue.Level, issue.Message, width) + "\n")
		}
	}

	if len(tokens) == 0 && !m.addingParam {
		sb.WriteString(dimStyle.Render(" (no params: press a to add)") + "\n")
	}

	if m.addingParam {
		inputW := m.addParamInputWidth()
		m.addParamInputs[0].Width = inputW
		m.addParamInputs[1].Width = inputW
		fmt.Fprintf(&sb, "%s%s %s\n",
			rowGutter(m.addParamFocus == 0),
			labelStyle.Render("+ Key  "),
			m.addParamInputs[0].View(),
		)
		fmt.Fprintf(&sb, "%s%s %s\n",
			rowGutter(m.addParamFocus == 1),
			labelStyle.Render("  Value"),
			m.addParamInputs[1].View(),
		)
		if m.addParamErr != "" {
			sb.WriteString(formErrorStyle.Render("  ✗  "+m.addParamErr) + "\n")
		}
	}

	return sb.String()
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m configModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	return m.syncScroll()
}

func (m configModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	next, cmd := m.update(msg)
	return next.syncScroll(), cmd
}

func (m configModel) bindings() []key.Binding {
	enter, cancel := kit.KeySubmit.Bind("confirm"), kit.KeyCancel.Bind("cancel")
	switch {
	case m.cfg == nil:
		return []key.Binding{key.NewBinding(key.WithKeys("n"), key.WithHelp("n", "create config"))}
	case m.filtering:
		return []key.Binding{kit.KeySubmit.Bind("keep filter"), kit.KeyCancel.Bind("clear")}
	case m.addingBlock, m.renamingBlock, m.editing:
		return []key.Binding{enter, cancel}
	case m.addingParam:
		return []key.Binding{kit.KeyFields.Bind("field"), enter, cancel}
	case m.paneRight:
		return []key.Binding{kit.KeyMove.Bind("move"), kit.KeyAdd.Bind("add"), kit.KeyEdit.Bind("edit"),
			kit.KeyToggle.Bind("toggle"), kit.KeyDelete.Bind("delete"), kit.KeyBack.Bind("hosts"), kit.KeySave.Bind("save")}
	}
	return []key.Binding{kit.KeyMove.Bind("move"), kit.KeyOpen.Bind("params"), kit.KeyFilter.Bind("filter"),
		kit.KeyAdd.Bind("add"), kit.KeyDelete.Bind("delete"), kit.KeySave.Bind("save"), kit.KeyAct.Bind("rename"),
		kit.KeyMoveItem.Bind("move host"), kit.KeyCopy.Bind("copy")}
}

func (m configModel) capturing() bool { return m.isBusy() }

func (m configModel) summary() string { return "" }

// refresh takes the config as the root has it: the same one with the
// cursors kept, or a new one after the SSH directory changed.
func (m configModel) refresh(d *appData) screen {
	switch {
	case d.sshDir != m.sshDir:
		n := newConfigModel(d.cfg, d.sshDir, d.historyDir)
		n.width, n.height = m.width, m.height
		return n.syncScroll()
	case d.cfg != m.cfg:
		return m.withConfig(d.cfg).syncScroll()
	}
	return m
}
