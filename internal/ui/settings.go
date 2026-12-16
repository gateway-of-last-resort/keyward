package ui

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// ── Settings screen ───────────────────────────────────────────────────────────

// The setting rows the cursor moves over, in display order.
const (
	settingPassword = iota
	settingSSHDir
	settingTheme
	settingCount
)

const (
	settingLabelWidth = 18
	// settingValueCol is where values start: the row's gutter, the label, the gap.
	settingValueCol = 2 + settingLabelWidth + 2
)

type settingsModel struct {
	width, height int
	masterKeyPath string
	sshDir        string
	vaultDir      string

	list kit.List

	// The SSH directory is edited in place, in its row.
	editing  bool
	dirInput textinput.Model
	dirOff   int
	dirErr   error

	themes *themeSaver
}

// sshDirCheckedMsg answers the check of a directory typed into the SSH
// directory row: dir is its absolute path, err why it cannot be used.
type sshDirCheckedMsg struct {
	dir string
	err error
}

func newSettingsModel(masterKeyPath, sshDir, vaultDir string) settingsModel {
	return settingsModel{
		masterKeyPath: masterKeyPath,
		sshDir:        sshDir,
		vaultDir:      vaultDir,
		list:          kit.NewList(settingCount).SetRows(settingCount),
		themes:        &themeSaver{},
	}
}

func (m settingsModel) update(msg tea.Msg) (settingsModel, tea.Cmd) {
	switch msg := msg.(type) {
	case sshDirCheckedMsg:
		return m.dirChecked(msg)
	case tea.KeyMsg:
		if m.editing {
			return m.updateDir(msg)
		}
		return m.updateRows(msg)
	}
	if m.editing {
		var cmd tea.Cmd
		m.dirInput, cmd = m.dirInput.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m settingsModel) updateRows(msg tea.KeyMsg) (settingsModel, tea.Cmd) {
	if list, ok := m.list.Update(msg); ok {
		m.list = list
		return m, nil
	}
	switch m.list.Cursor() {
	case settingPassword:
		if kit.KeyOpen.Is(msg) {
			return m, pushLayer(newPasswordModel(m.masterKeyPath))
		}
	case settingSSHDir:
		if kit.KeyOpen.Is(msg) {
			return m.editDir()
		}
	case settingTheme:
		if kit.KeyChoose.Is(msg) || kit.KeyOpen.Is(msg) {
			step := 1
			if kit.KeyArrowLeft.Is(msg) {
				step = -1
			}
			return m.changeTheme(step)
		}
	}
	return m, nil
}

func (m settingsModel) changeTheme(step int) (settingsModel, tea.Cmd) {
	n := len(kit.Themes)
	if n < 2 {
		return m, showStatus(statusNotice, kit.Current().Name+" is the only theme so far")
	}
	i := slices.IndexFunc(kit.Themes, func(t kit.Theme) bool { return t.Name == kit.Current().Name })
	next := kit.Themes[(max(i, 0)+step+n)%n]
	applyTheme(next)
	return m, m.themes.save(m.vaultDir, next.Name)
}

// ── SSH directory ─────────────────────────────────────────────────────────────

func (m settingsModel) editDir() (settingsModel, tea.Cmd) {
	// Only "~/" is expanded back, so a Windows "~\" path is edited in full.
	value := kit.DisplayPath(m.sshDir)
	if !strings.HasPrefix(value, "~/") {
		value = m.sshDir
	}
	in := textinput.New()
	in.Prompt = ""
	in.Placeholder = "path to the .ssh directory"
	in.CharLimit = 4096
	in.SetValue(value)
	in.CursorEnd()
	cmd := in.Focus()
	m.editing, m.dirInput, m.dirOff, m.dirErr = true, in, 0, nil
	return m.scrollDir(), cmd
}

func (m settingsModel) updateDir(msg tea.KeyMsg) (settingsModel, tea.Cmd) {
	switch {
	case kit.KeyCancel.Is(msg):
		m.editing = false
		return m, nil
	case kit.KeySubmit.Is(msg):
		input := m.dirInput.Value()
		return m, runBusy("checking the directory", func() tea.Msg { return checkSSHDir(input) })
	}
	m.dirErr = nil
	var cmd tea.Cmd
	m.dirInput, cmd = m.dirInput.Update(msg)
	return m.scrollDir(), cmd
}

func checkSSHDir(input string) sshDirCheckedMsg {
	dir, err := app.ResolveSSHDir(input)
	if err == nil {
		return sshDirCheckedMsg{dir: dir}
	}
	text := err.Error()
	if abs, absErr := app.AbsPath(strings.TrimSpace(input)); absErr == nil && strings.TrimSpace(input) != "" {
		text = strings.ReplaceAll(text, abs, kit.DisplayPath(abs))
	}
	return sshDirCheckedMsg{err: errors.New(text)}
}

func (m settingsModel) dirChecked(msg sshDirCheckedMsg) (settingsModel, tea.Cmd) {
	if !m.editing {
		return m, nil
	}
	if msg.err != nil {
		m.dirErr = msg.err
		return m, nil
	}
	m.editing = false
	if msg.dir == filepath.Clean(m.sshDir) {
		return m, nil
	}
	// The row changes when the root has read the new directory and calls
	// refresh, so a directory it cannot read is never shown as in use.
	return m, func() tea.Msg { return settingsSSHDirChangedMsg{sshDir: msg.dir} }
}

func (m settingsModel) valueWidth() int {
	return max(m.width-settingValueCol-kit.RightMargin, 10)
}

func (m settingsModel) scrollDir() settingsModel {
	m.dirOff = kit.InputOffset(m.dirOff, m.dirInput.Position(), len([]rune(m.dirInput.Value())), m.valueWidth())
	return m
}

// ── view ─────────────────────────────────────────────────────────────────────

func (m settingsModel) view() string {
	vw := m.valueWidth()
	lines := []string{
		kit.Section("Vault", m.width),
		m.row(settingPassword, "Master password", "change", kit.Faint("change")),
	}
	if m.editing {
		lines = append(lines, m.dirEditor()...)
	} else {
		dir := kit.FitLeft(kit.DisplayPath(m.sshDir), vw)
		lines = append(lines, m.row(settingSSHDir, "SSH directory", dir, nameStyle.Render(dir)))
	}
	lines = append(lines,
		settingLine("Vault directory", kit.Faint(kit.FitLeft(kit.DisplayPath(m.vaultDir), vw))),
		"",
		kit.Section("Appearance", m.width),
		m.themeRow(),
	)
	lines = append(lines, m.footer(len(lines))...)
	if m.height > 0 && len(lines) > m.height {
		lines = lines[:m.height]
	}
	return strings.Join(lines, "\n")
}

// row draws a setting the cursor can be on: plain is its value on the selected
// row, whose style colours it, styled is its value otherwise.
func (m settingsModel) row(i int, label, plain, styled string) string {
	if m.list.Cursor() == i {
		return kit.Row(kit.Pad(label, settingLabelWidth)+"  "+plain, m.width-kit.RightMargin, true)
	}
	return settingLine(label, styled)
}

func settingLine(label, value string) string {
	return kit.Gutter(false) + kit.Label(kit.Pad(label, settingLabelWidth)) + "  " + value
}

func (m settingsModel) dirEditor() []string {
	vw := m.valueWidth()
	lines := []string{kit.Gutter(true) + kit.Label(kit.Pad("SSH directory", settingLabelWidth)) + "  " +
		kit.InputView(m.dirInput, m.dirOff, vw)}
	if m.dirErr != nil {
		indent := strings.Repeat(" ", settingValueCol)
		for _, l := range errorLines(m.dirErr, vw, 3) {
			lines = append(lines, indent+kit.Danger(l))
		}
	}
	return lines
}

// themeRow lists the themes with the one in use marked, or that one alone when
// they do not fit side by side. Off the cursor the one in use reads like any
// other value: in the accent colour it would look like a second selection.
func (m settingsModel) themeRow() string {
	var plain, styled []string
	var chosenPlain, chosenStyled string
	for _, t := range kit.Themes {
		if t.Name == kit.Current().Name {
			chosenPlain, chosenStyled = "‹ "+t.Name+" ›", nameStyle.Render(t.Name)
			plain, styled = append(plain, chosenPlain), append(styled, chosenStyled)
			continue
		}
		plain, styled = append(plain, nameStyle.Render(t.Name)), append(styled, kit.Faint(t.Name))
	}
	allPlain, allStyled := strings.Join(plain, "   "), strings.Join(styled, "   ")
	if kit.Width(allPlain) > m.valueWidth() {
		allPlain, allStyled = chosenPlain, chosenStyled
	}
	return m.row(settingTheme, "Theme", allPlain, allStyled)
}

// footer is the version line, a few rows below the settings and left out when
// there is no room for it.
func (m settingsModel) footer(used int) []string {
	blanks := min(4, m.height-used-1)
	if blanks < 0 {
		return nil
	}
	text := kit.FitRight("keyward "+Version+" · github.com/gateway-of-last-resort", m.width)
	pad := max((m.width-kit.Width(text))/2, 0)
	return append(make([]string, blanks), strings.Repeat(" ", pad)+kit.Faint(text))
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m settingsModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	if m.editing {
		m = m.scrollDir()
	}
	return m
}

func (m settingsModel) handle(msg tea.Msg) (screen, tea.Cmd) { return m.update(msg) }

func (m settingsModel) bindings() []key.Binding {
	if m.editing {
		return []key.Binding{kit.KeySubmit.Bind("save"), kit.KeyCancel.Bind("cancel")}
	}
	out := []key.Binding{kit.KeyMove.Bind("move")}
	switch {
	case m.list.Cursor() != settingTheme:
		out = append(out, kit.KeyOpen.Bind("change"))
	case len(kit.Themes) > 1:
		out = append(out, kit.KeyOpen.Bind("change"), kit.KeyChoose.Bind("choose"))
	}
	return out
}

func (m settingsModel) helpBindings() []key.Binding {
	out := append(kit.ListKeys(), kit.KeyOpen.Bind("change"))
	if len(kit.Themes) > 1 {
		out = append(out, kit.KeyChoose.Bind("choose theme"))
	}
	return out
}

func (m settingsModel) capturing() bool { return m.editing }

func (m settingsModel) inputLine(int) string { return "" }

func (m settingsModel) summary() string { return "" }

func (m settingsModel) refresh(d *appData) screen {
	m.sshDir = d.sshDir
	return m
}

// ── Theme ────────────────────────────────────────────────────────────────────

// themeSaver writes the chosen theme off the event loop. Saves run on their own
// goroutines, so each writes the latest choice, not the one it was started
// with, and an older save cannot undo a newer one.
type themeSaver struct {
	latest atomic.Value // string
	write  sync.Mutex
}

func (s *themeSaver) save(vaultDir, name string) tea.Cmd {
	s.latest.Store(name)
	return func() tea.Msg {
		s.write.Lock()
		defer s.write.Unlock()
		latest, _ := s.latest.Load().(string)
		if err := app.UpdatePrefs(vaultDir, func(p *storage.Prefs) { p.Theme = latest }); err != nil {
			return errMsg{fmt.Errorf("theme not saved for the next start: %w", err)}
		}
		return nil
	}
}

// ── Change master password ───────────────────────────────────────────────────

// The form fields that no app.Field names.
const (
	settingsFieldConfirm = "confirm-password"
	settingsFieldSubmit  = "submit"
)

// settingsPasswordChangedMsg is emitted on successful password change.
type settingsPasswordChangedMsg struct{}

// passwordModel is the form layer that changes the master password.
type passwordModel struct {
	masterKeyPath string
	form          kit.Form
	// changing covers the moment before the root stops passing keys on: a
	// second enter must not start another change against the same file.
	changing bool
}

func newPasswordModel(masterKeyPath string) passwordModel {
	return passwordModel{
		masterKeyPath: masterKeyPath,
		form: kit.NewForm("Change master password",
			kit.PasswordField(string(app.FieldCurrentPassword), "Current", ""),
			kit.PasswordField(string(app.FieldNewPassword), "New", ""),
			kit.PasswordField(settingsFieldConfirm, "Confirm", ""),
			kit.Button(settingsFieldSubmit, "Change password"),
		),
	}
}

func (m passwordModel) update(msg tea.Msg) (passwordModel, tea.Cmd) {
	switch msg := msg.(type) {
	case vaultErrMsg:
		m.changing = false
		return m.fail(msg.err)
	case settingsPasswordChangedMsg:
		m.form = m.form.ClearSecrets()
		return m, tea.Batch(popLayer(), showStatus(statusSuccess, "master password changed"))
	case tea.KeyMsg:
		if m.changing {
			return m, nil
		}
	}
	form, event, cmd := m.form.Update(msg)
	m.form = form
	switch event {
	case kit.FormSubmit:
		return m.submit()
	case kit.FormCancel:
		m.form = m.form.ClearSecrets()
		return m, popLayer()
	}
	return m, cmd
}

func (m passwordModel) submit() (passwordModel, tea.Cmd) {
	current := m.form.Value(string(app.FieldCurrentPassword))
	next := m.form.Value(string(app.FieldNewPassword))
	m.form = m.form.ClearErrors()
	switch {
	case current == "":
		m.form = m.form.SetError(string(app.FieldCurrentPassword), "current password must not be empty")
	case next == "":
		m.form = m.form.SetError(string(app.FieldNewPassword), "new password must not be empty")
	case next != m.form.Value(settingsFieldConfirm):
		m.form = m.form.Set(settingsFieldConfirm, "").SetError(settingsFieldConfirm, "passwords do not match")
	default:
		masterKeyPath := m.masterKeyPath
		m.changing = true
		return m, runBusy("changing the master password", func() tea.Msg {
			if err := app.ChangePassword(masterKeyPath, current, next); err != nil {
				return vaultErrMsg{err}
			}
			return settingsPasswordChangedMsg{}
		})
	}
	return m, nil
}

// fail puts a failed change under the field it is about, or in the message area.
func (m passwordModel) fail(err error) (passwordModel, tea.Cmd) {
	field, ok := app.FieldOf(err)
	if !ok {
		return m, showStatus(statusError, err.Error())
	}
	if field == app.FieldCurrentPassword {
		m.form = m.form.Set(string(field), "")
	}
	m.form = m.form.SetError(string(field), err.Error())
	return m, nil
}

func (m passwordModel) setSize(w, h int) screen {
	m.form = m.form.SetSize(w, h)
	return m
}

func (m passwordModel) handle(msg tea.Msg) (screen, tea.Cmd) { return m.update(msg) }
func (m passwordModel) view() string                         { return m.form.View() }
func (m passwordModel) bindings() []key.Binding              { return m.form.Keys() }
func (m passwordModel) capturing() bool                      { return true }
func (m passwordModel) inputLine(int) string                 { return "" }
func (m passwordModel) summary() string                      { return "" }
func (m passwordModel) refresh(*appData) screen              { return m }
