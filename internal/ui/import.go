package ui

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// importModel is the form that copies an existing private key into the SSH
// directory, a layer on the SSH Keys tab.
type importModel struct {
	sshDir string
	form   kit.Form
	// conflict is set once an import found the name taken: only then does the
	// overwrite toggle show and count.
	conflict bool
}

// importResultMsg hands what the import command returned back to the form.
type importResultMsg struct{ result tea.Msg }

const (
	importPath      = string(app.FieldPath)
	importOverwrite = "overwrite"
	importTarget    = "target"
	importSubmit    = "import"
)

func newImportModel(sshDir string) importModel {
	form := kit.NewForm("Import key",
		kit.TextField(importPath, "Private key", "path to the private key file", ""),
		kit.ToggleField(importOverwrite, "Overwrite", "replace the key already there", false),
		kit.InfoField("gap", "", ""),
		kit.InfoField(importTarget, "will copy to", "-"),
		kit.Button(importSubmit, "Import key"),
	)
	return importModel{sshDir: sshDir, form: form.Show(importOverwrite, false)}
}

// edited follows a change to the path: a new source has not been found to
// clash with anything yet, so the overwrite toggle goes and is unticked.
func (m importModel) edited() importModel {
	if m.form.Focused() != importPath {
		return m
	}
	if m.conflict {
		if m.form.On(importOverwrite) {
			m.form, _, _ = m.form.Focus(importOverwrite).Update(tea.KeyMsg{Type: tea.KeySpace})
		}
		m.form = m.form.Focus(importPath).Show(importOverwrite, false)
		m.conflict = false
	}
	target := "-"
	if p := strings.TrimSpace(m.form.Value(importPath)); p != "" {
		target = kit.DisplayPath(filepath.Join(m.sshDir, filepath.Base(keys.ExpandTilde(p))))
	}
	m.form = m.form.Set(importTarget, target)
	return m
}

func (m importModel) submit() (importModel, tea.Cmd) {
	m.form = m.form.ClearErrors()
	path := strings.TrimSpace(m.form.Value(importPath))
	if path == "" {
		m.form = m.form.SetError(importPath, "enter the path to a private key")
		return m, nil
	}
	return m, runBusy("importing key", m.run(path, m.conflict && m.form.On(importOverwrite)))
}

// run imports the key off the event loop. The result comes back to the form so
// that a failure can be shown under the path.
func (m importModel) run(path string, overwrite bool) tea.Cmd {
	cmd := importKeyCmd(m.sshDir, path)
	if overwrite {
		sshDir := m.sshDir
		cmd = func() tea.Msg {
			k, err := app.ImportKey(sshDir, path, true)
			if err != nil {
				return errMsg{err}
			}
			return keyImportedMsg{key: k}
		}
	}
	return func() tea.Msg { return importResultMsg{cmd()} }
}

// finish closes the form after an import, or shows why there was none.
func (m importModel) finish(res importResultMsg) (importModel, tea.Cmd) {
	failed, ok := res.result.(errMsg)
	if !ok {
		return m, tea.Sequence(popLayer(), func() tea.Msg { return res.result })
	}
	field, ok := app.FieldOf(failed.err)
	if !ok {
		return m, func() tea.Msg { return failed }
	}
	m.form = m.form.SetError(string(field), importErrorText(failed.err))
	if errors.Is(failed.err, keys.ErrKeyAlreadyExists) {
		m.conflict = true
		m.form = m.form.Show(importOverwrite, true).Focus(importOverwrite)
	}
	return m, nil
}

// importErrorText words a failure for the line under the path field, which
// already shows the path.
func importErrorText(err error) string {
	switch {
	case errors.Is(err, keys.ErrSourceNotFound):
		return "no such file"
	case errors.Is(err, keys.ErrKeyAlreadyExists):
		taken := strings.TrimPrefix(err.Error(), keys.ErrKeyAlreadyExists.Error()+": ")
		return kit.FitLeft(kit.DisplayPath(taken), 36) + " already exists"
	case errors.Is(err, keys.ErrInvalidKey):
		switch s := err.Error(); {
		case strings.HasSuffix(s, ".pub does not match the private key"):
			return "the .pub next to it belongs to another key"
		case strings.HasSuffix(s, ".pub is not a public key"):
			return "the .pub next to it is not a public key"
		}
		return "not an SSH private key"
	}
	return err.Error()
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m importModel) setSize(w, h int) screen {
	m.form = m.form.SetSize(w, h)
	return m
}

func (m importModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	if res, ok := msg.(importResultMsg); ok {
		return m.finish(res)
	}
	form, event, cmd := m.form.Update(msg)
	m.form = form
	switch event {
	case kit.FormCancel:
		return m, popLayer()
	case kit.FormSubmit:
		return m.submit()
	case kit.FormEdit:
		m = m.edited()
	}
	return m, cmd
}

func (m importModel) view() string { return m.form.View() }

func (m importModel) bindings() []key.Binding { return m.form.Keys() }

func (m importModel) capturing() bool { return true }

func (m importModel) inputLine(int) string { return "" }

func (m importModel) summary() string { return "" }

func (m importModel) refresh(*appData) screen { return m }
