package ui

import (
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// Field IDs. An app.FieldError naming one of them shows under that field.
const (
	detailFieldComment    = "comment"
	detailFieldPassphrase = "passphrase"
	detailFieldConfirm    = "confirm"
	detailFieldTags       = "tags"
	detailFieldOtherTags  = "other-tags"
	detailFieldNote       = "note"
	detailFieldSubmit     = "submit"
)

var predefinedTags = []string{"work", "personal", "server", "deploy", "git", "backup"}

// formLayer is what the forms over the key details share: a kit.Form that
// takes the whole tab and every key.
type formLayer struct{ form kit.Form }

func (l formLayer) view() string            { return l.form.View() }
func (l formLayer) bindings() []key.Binding { return l.form.Keys() }
func (l formLayer) capturing() bool         { return true }
func (l formLayer) inputLine(int) string    { return "" }
func (l formLayer) summary() string         { return "" }

// detailFormTitle names the form and its key by file name alone: after a long
// directory the name would be cut off the line.
func detailFormTitle(what string, k keys.Key) string {
	return what + "  " + detailName(k)
}

// detailResultMsg brings an operation's outcome back to the form that started
// it, so that a failure is shown there and the form stays open.
type detailResultMsg struct{ result tea.Msg }

func detailResult(cmd tea.Cmd) tea.Cmd {
	return func() tea.Msg { return detailResultMsg{cmd()} }
}

// detailDone closes the form and hands result to the root.
func detailDone(result tea.Msg) tea.Cmd {
	return tea.Sequence(popLayer(), func() tea.Msg { return result })
}

// ── rotation ─────────────────────────────────────────────────────────────────

// rotateFormModel replaces a key's pair with a new one.
type rotateFormModel struct {
	formLayer
	key  keys.Key
	tags []string // carried over to the new key, as is the note
	note string
	// warned is set while the empty passphrase warning is up; the next submit
	// goes through.
	warned bool
}

func newRotateForm(k keys.Key, meta *storage.KeyMetadata) rotateFormModel {
	m := rotateFormModel{key: k, formLayer: formLayer{kit.NewForm(detailFormTitle("Rotate key", k),
		kit.TextField(detailFieldComment, "Comment", "key comment", kit.StripControl(k.Comment)),
		kit.PasswordField(detailFieldPassphrase, "Passphrase", "new passphrase, empty for none"),
		kit.PasswordField(detailFieldConfirm, "Confirm", "repeat the passphrase"),
		kit.Button(detailFieldSubmit, "Rotate key"),
	)}}
	if meta != nil {
		m.tags, m.note = meta.Tags, meta.Note
	}
	return m
}

func (m rotateFormModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	if done, ok := msg.(detailResultMsg); ok {
		if failed, ok := done.result.(errMsg); ok {
			// The secrets are gone, so typing starts over at the first of them.
			m.form = m.form.Focus(detailFieldPassphrase)
			return m, func() tea.Msg { return failed }
		}
		return m, detailDone(done.result)
	}
	form, event, cmd := m.form.Update(msg)
	m.form = form
	switch event {
	case kit.FormCancel:
		m.form = m.form.ClearSecrets()
		return m, popLayer()
	case kit.FormEdit:
		if m.warned {
			m.warned = false
			m.form = m.form.ClearErrors()
		}
	case kit.FormSubmit:
		return m.submit()
	}
	return m, cmd
}

func (m rotateFormModel) submit() (screen, tea.Cmd) {
	pass := m.form.Value(detailFieldPassphrase)
	if pass != m.form.Value(detailFieldConfirm) {
		m.warned = false
		m.form = m.form.ClearErrors().ClearSecrets().SetError(detailFieldPassphrase, "passphrases do not match")
		return m, nil
	}
	if pass == "" && !m.warned {
		m.warned = true
		m.form = m.form.SetWarning(detailFieldSubmit, "the key will be unencrypted, enter again to rotate")
		return m, nil
	}
	cmd := rotateKeyCmd(m.key, m.tags, m.note, m.form.Value(detailFieldComment), pass)
	m.warned = false
	m.form = m.form.ClearSecrets().ClearErrors()
	return m, runBusy("rotating "+detailName(m.key), detailResult(cmd))
}

// fieldError puts a failure that blames one of the fields under it.
func (m rotateFormModel) fieldError(field app.Field, err error) (screen, bool) {
	marked := m.form.SetError(string(field), err.Error())
	if marked.Error(string(field)) == "" {
		return m, false
	}
	m.form = marked
	return m, true
}

func (m rotateFormModel) setSize(w, h int) screen {
	m.form = m.form.SetSize(w, h)
	return m
}

func (m rotateFormModel) refresh(*appData) screen { return m }

// ── tags and note ────────────────────────────────────────────────────────────

// metaFormModel edits a key's tags and note.
type metaFormModel struct {
	formLayer
	key keys.Key
	// other are tags keyward does not offer (restored from elsewhere). They are
	// shown but not picked from, and saving keeps them.
	other []string
}

func newMetaForm(k keys.Key, meta *storage.KeyMetadata) metaFormModel {
	m := metaFormModel{key: k}
	var picked []string
	var note string
	if meta != nil {
		for _, t := range meta.Tags {
			if slices.Contains(predefinedTags, t) {
				picked = append(picked, t)
			} else {
				m.other = append(m.other, t)
			}
		}
		note = meta.Note
	}
	other := kit.InfoField(detailFieldOtherTags, "Other tags", kit.StripControl(strings.Join(m.other, ", ")))
	m.formLayer = formLayer{kit.NewForm(detailFormTitle("Tags and note", k),
		kit.TagsField(detailFieldTags, "Tags", predefinedTags, picked),
		other,
		kit.AreaField(detailFieldNote, "Note", "add a note...", note),
		kit.Button(detailFieldSubmit, "Save"),
	).Show(detailFieldOtherTags, len(m.other) > 0)}
	return m
}

func (m metaFormModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	form, event, cmd := m.form.Update(msg)
	m.form = form
	switch event {
	case kit.FormCancel:
		return m, popLayer()
	case kit.FormSubmit:
		return m, detailDone(keyMetaUpdatedMsg{
			key:  m.key,
			tags: append(m.form.Tags(detailFieldTags), m.other...),
			note: strings.TrimSpace(m.form.Value(detailFieldNote)),
		})
	}
	return m, cmd
}

func (m metaFormModel) setSize(w, h int) screen {
	m.form = m.form.SetSize(w, h)
	return m
}

func (m metaFormModel) refresh(*appData) screen { return m }
