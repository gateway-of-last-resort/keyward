package ui

import (
	"errors"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

// ── The screens before the vault is open ─────────────────────────────────────

const fieldMasterPassword = "master-password"

// entryWidth is the width of the centred form on these two screens.
const entryWidth = 56

// setupSized gives a form of these screens its width; it never scrolls.
func setupSized(form kit.Form, width int) kit.Form {
	return form.SetSize(min(width, entryWidth), 0)
}

// entryView centres the heading lines and the form in the body. busy makes up
// for the two rows the spinner takes from it, so nothing moves when it appears.
func entryView(width, height int, busy bool, form kit.Form, heading ...string) string {
	if busy {
		height += 2
	}
	lines := make([]string, max((height-8)/3, 0))
	for _, h := range heading {
		lines = append(lines, strings.Repeat(" ", max((width-kit.Width(h))/2, 0))+h)
	}
	lines = append(lines, "")

	left := strings.Repeat(" ", max((width-entryWidth)/2, 0))
	// The first row of a form is its section title, which the heading replaces.
	for _, row := range strings.Split(setupSized(form, width).View(), "\n")[1:] {
		if row != "" {
			row = left + row
		}
		lines = append(lines, row)
	}
	return strings.Join(lines, "\n")
}

func quitBinding() key.Binding {
	return key.NewBinding(key.WithKeys("ctrl+c"), key.WithHelp("ctrl+c", "quit"))
}

// ── Setup screen (first run) ──────────────────────────────────────────────────

type setupModel struct {
	width, height int
	vaultDir      string
	masterKeyPath string

	form       kit.Form
	submitting bool
}

func newSetupModel(vaultDir, masterKeyPath string) setupModel {
	return setupModel{
		vaultDir:      vaultDir,
		masterKeyPath: masterKeyPath,
		form: kit.NewForm("",
			kit.PasswordField(fieldMasterPassword, "Master password", "choose a strong password"),
			kit.PasswordField(fieldConfirmPassword, "Confirm", "repeat it"),
			kit.Button(fieldSubmit, "Create vault"),
		).CenterButton(),
	}
}

func (m setupModel) update(msg tea.Msg) (setupModel, tea.Cmd) {
	switch msg := msg.(type) {
	case vaultErrMsg:
		m.submitting = false
		m.form = m.form.ClearSecrets().Focus(fieldMasterPassword)
		return m, showStatus(statusError, msg.err.Error())
	case tea.KeyMsg:
		if m.submitting {
			return m, nil
		}
	}
	form, event, cmd := setupSized(m.form, m.width).Update(msg)
	m.form = form
	if event == kit.FormSubmit {
		return m.submit()
	}
	return m, cmd
}

func (m setupModel) submit() (setupModel, tea.Cmd) {
	pass := m.form.Value(fieldMasterPassword)
	switch {
	case pass == "":
		m.form = m.form.SetError(fieldMasterPassword, "password must not be empty")
	case pass != m.form.Value(fieldConfirmPassword):
		m.form = m.form.Set(fieldConfirmPassword, "").SetError(fieldConfirmPassword, "passwords do not match")
	default:
		vaultDir, masterKeyPath := m.vaultDir, m.masterKeyPath
		m.submitting = true
		m.form = m.form.ClearSecrets()
		return m, runBusy("creating the vault", func() tea.Msg {
			v, err := app.InitVault(vaultDir, masterKeyPath, pass)
			if err != nil {
				return vaultErrMsg{err}
			}
			return vaultReadyMsg{identity: v.Identity, store: v.Store, setAside: v.SetAside}
		})
	}
	return m, nil
}

func (m setupModel) view() string {
	return entryView(m.width, m.height, m.submitting, m.form,
		kit.Accent("Create your vault"), kit.Faint("a master password protects it"))
}

func (m setupModel) bindings() []key.Binding {
	enter := "next"
	if m.form.Focused() == fieldSubmit {
		enter = "create vault"
	}
	return []key.Binding{kit.KeyFields.Bind("field"), kit.KeySubmit.Bind(enter), quitBinding()}
}

// ── Unlock screen (subsequent runs) ──────────────────────────────────────────

type unlockModel struct {
	width, height int
	vaultDir      string
	masterKeyPath string

	form      kit.Form
	unlocking bool
}

func newUnlockModel(vaultDir, masterKeyPath string) unlockModel {
	return unlockModel{
		vaultDir:      vaultDir,
		masterKeyPath: masterKeyPath,
		form: kit.NewForm("",
			kit.PasswordField(fieldMasterPassword, "Master password", ""),
			kit.Button(fieldSubmit, "Unlock"),
		).CenterButton(),
	}
}

func (m unlockModel) update(msg tea.Msg) (unlockModel, tea.Cmd) {
	switch msg := msg.(type) {
	case vaultErrMsg:
		m.unlocking = false
		m.form = m.form.ClearSecrets().Focus(fieldMasterPassword)
		if errors.Is(msg.err, crypto.ErrWrongPassword) {
			m.form = m.form.SetError(fieldMasterPassword, "wrong master password")
			return m, nil
		}
		return m, showStatus(statusError, msg.err.Error())
	case tea.KeyMsg:
		if m.unlocking {
			return m, nil
		}
		if kit.KeySubmit.Is(msg) && m.form.Focused() == fieldMasterPassword {
			return m.submit()
		}
	}
	form, event, cmd := setupSized(m.form, m.width).Update(msg)
	m.form = form
	if event == kit.FormSubmit {
		return m.submit()
	}
	return m, cmd
}

func (m unlockModel) submit() (unlockModel, tea.Cmd) {
	pass := m.form.Value(fieldMasterPassword)
	if pass == "" {
		m.form = m.form.SetError(fieldMasterPassword, "password must not be empty")
		return m, nil
	}

	vaultDir, masterKeyPath := m.vaultDir, m.masterKeyPath
	m.unlocking = true
	m.form = m.form.ClearSecrets()
	return m, runBusy("unlocking the vault", func() tea.Msg {
		v, err := app.UnlockVault(vaultDir, masterKeyPath, pass)
		if err != nil {
			return vaultErrMsg{err}
		}
		return vaultReadyMsg{identity: v.Identity, store: v.Store, setAside: v.SetAside}
	})
}

func (m unlockModel) view() string {
	return entryView(m.width, m.height, m.unlocking, m.form, kit.Accent("Unlock the vault"))
}

func (m unlockModel) bindings() []key.Binding {
	return []key.Binding{kit.KeySubmit.Bind("unlock"), quitBinding()}
}
