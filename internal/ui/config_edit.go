package ui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// openEdit opens the field in a row with value in it, the cursor at its end.
func (m configModel) openEdit(kind editKind, value string) configModel {
	m.edit, m.editErr, m.inputOff = kind, "", 0
	m.input.SetValue(value)
	m.input.CursorEnd()
	m.input.Focus()
	m.editFrom = m.input.Value()
	return m.layout()
}

func (m configModel) closeEdit() configModel {
	m.edit, m.editErr = editNone, ""
	m.input.SetValue("")
	m.input.Blur()
	return m
}

func (m configModel) editKey(km tea.KeyMsg) (configModel, tea.Cmd) {
	switch {
	case kit.KeyCancel.Is(km):
		return m.closeEdit(), nil
	case kit.KeySubmit.Is(km):
		return m.commitEdit(), nil
	}
	before := m.input.Value()
	m.input, _ = m.input.Update(km)
	m.inputOff = kit.InputOffset(m.inputOff, m.input.Position(), len([]rune(m.input.Value())), m.inputWidth())
	if m.input.Value() != before {
		m.editErr = ""
	}
	return m, nil
}

// commitEdit applies the field in the row. An empty host pattern or a value
// the keyword does not take keeps the field open. A rename or a value left as
// it opened changes nothing: the field turns a tab into a space, which would
// otherwise rewrite the line.
func (m configModel) commitEdit() configModel {
	if (m.edit == editRename || m.edit == editValue) && m.input.Value() == m.editFrom {
		return m.closeEdit()
	}
	val := strings.TrimSpace(m.input.Value())
	switch m.edit {
	case editAddHost, editCopyHost, editRename:
		if val == "" {
			return m
		}
	}
	switch m.edit {
	case editAddHost:
		config.AddBlock(m.cfg, val)
		m = m.selectBlock(len(m.cfg.Blocks) - 1)
	case editCopyHost:
		config.DuplicateBlock(m.cfg, m.block, val)
		m.block++
		m.params = m.params.Select(0)
	case editRename:
		if blk := &m.cfg.Blocks[m.block]; val != blk.Pattern {
			config.RenameHost(blk, val)
			m.cfg.Modified = true
		}
	case editValue:
		blk := &m.cfg.Blocks[m.block]
		idx := paramTokenIdx(blk, m.params.Cursor())
		if idx < 0 {
			break
		}
		if err := config.ValidateParamValue(blk.Tokens[idx].Key, val); err != nil {
			m.editErr = err.Error()
			return m
		}
		if val != blk.Tokens[idx].Value {
			blk.Tokens[idx].Value = val
			blk.Tokens[idx].Raw = ""
			m.cfg.Modified = true
		}
	}
	// A new host must not be added out of sight.
	if (m.edit == editAddHost || m.edit == editCopyHost) && !m.hasBlock() {
		m.filter = m.filter.Clear()
	}
	return m.closeEdit()
}

// inputWidth is the window the field in the row scrolls within.
func (m configModel) inputWidth() int {
	left, right := m.paneWidths()
	if m.edit == editValue {
		_, valueW := m.paramColumns(right)
		return valueW
	}
	return hostTextWidth(left) + 2
}

// openForm opens the form that adds a parameter to the selected block.
func (m configModel) openForm() configModel {
	m.form = kit.NewForm("New parameter for "+hostName(&m.cfg.Blocks[m.block]),
		kit.TextField("key", "Key", "e.g. IdentityFile", ""),
		kit.TextField("value", "Value", "", ""),
		kit.Button("add", "Add parameter"),
	)
	m.adding = true
	return m.layout()
}

func (m configModel) formKey(km tea.KeyMsg) (configModel, tea.Cmd) {
	if kit.KeySubmit.Is(km) && m.form.Focused() == "key" {
		key := strings.TrimSpace(m.form.Value("key"))
		if err := validateParamKey(key); err != nil {
			m.form = m.form.SetError("key", err.Error())
			return m, nil
		}
		// OpenSSH gains keywords faster than the dictionary does, so an
		// unknown one is added as written, with a word about it.
		if !config.IsValidSSHKeyword(key) {
			m.form = m.form.SetWarning("key", key+" is not a keyword keyward knows; it is added as written").Focus("value")
			return m, nil
		}
	}
	f, ev, cmd := m.form.Update(km)
	m.form = f
	switch ev {
	case kit.FormCancel:
		m.adding = false
	case kit.FormSubmit:
		return m.addParam(), nil
	}
	return m, cmd
}

// addParam adds what the form holds to the selected block, after its last
// parameter, and selects it.
func (m configModel) addParam() configModel {
	key := strings.TrimSpace(m.form.Value("key"))
	val := strings.TrimSpace(m.form.Value("value"))
	if err := validateParamKey(key); err != nil {
		m.form = m.form.SetError("key", err.Error())
		return m
	}
	if err := config.ValidateParamValue(key, val); err != nil {
		m.form = m.form.SetError("value", err.Error())
		return m
	}
	blk := &m.cfg.Blocks[m.block]
	config.AddParam(blk, key, val)
	m.cfg.Modified = true
	m.adding = false
	last := 0
	for i, t := range paramTokens(*blk) {
		if t.Type == config.PARAM {
			last = i
		}
	}
	m.params = m.params.SetLen(len(paramTokens(*blk))).Select(last)
	return m
}
