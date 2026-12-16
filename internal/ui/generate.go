package ui

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// generateModel is the new-key form, a layer on the SSH Keys tab.
type generateModel struct {
	sshDir string
	form   kit.Form
	named  bool // the user has typed a file name, so it no longer follows the algorithm
}

// generateResultMsg carries the outcome of a key generation back to the form.
type generateResultMsg struct {
	key keys.Key
	err error
}

// The form's fields. The ones app.GenerateKey can blame carry its names.
const (
	genAlgo    = "algorithm"
	genNoBits  = "no-bits"
	genBits    = string(app.FieldBits)
	genName    = string(app.FieldFilename)
	genDir     = string(app.FieldDirectory)
	genComment = "comment"
	genPass    = "passphrase"
	genConfirm = "confirm"
	genEmpty   = "allow-empty"
	genTarget  = "target"
	genSubmit  = "generate"
)

// genAlgorithms is in the order of the Algorithm field's choices.
var genAlgorithms = []keys.Algorithm{keys.AlgorithmEd25519, keys.AlgorithmRSA}

func genDefaultName(a keys.Algorithm) string { return "id_" + algoName(string(a)) }

func newGenerateModel(sshDir string) generateModel {
	form := kit.NewForm("New key",
		kit.ChoiceField(genAlgo, "Algorithm", []string{"ed25519", "rsa"}, 0),
		kit.InfoField(genNoBits, "Bit size", "-  (rsa only)"),
		kit.TextField(genBits, "Bit size", "", "4096"),
		kit.TextField(genName, "File name", "", genDefaultName(keys.AlgorithmEd25519)),
		// Forward slashes: "~/" is what gets expanded, on Windows too.
		kit.TextField(genDir, "Directory", "", filepath.ToSlash(kit.DisplayPath(sshDir))),
		kit.TextField(genComment, "Comment", "optional", ""),
		kit.PasswordField(genPass, "Passphrase", ""),
		kit.PasswordField(genConfirm, "Confirm", ""),
		kit.ToggleField(genEmpty, "Empty passphrase", "allow, the key is stored unencrypted", false),
		kit.InfoField("gap", "", ""),
		kit.InfoField(genTarget, "will create", ""),
		kit.Button(genSubmit, "Generate key"),
	)
	m := generateModel{sshDir: sshDir, form: form.Show(genBits, false)}
	return m.preview()
}

func (m generateModel) algorithm() keys.Algorithm { return genAlgorithms[m.form.Choice(genAlgo)] }

// dir is the absolute directory the key goes to.
func (m generateModel) dir() (string, error) {
	d := strings.TrimSpace(m.form.Value(genDir))
	if d == "" {
		d = m.sshDir
	}
	return app.AbsPath(d)
}

// preview shows the two files the form will write.
func (m generateModel) preview() generateModel {
	target := kit.Dash("")
	name := strings.TrimSpace(m.form.Value(genName))
	if dir, err := m.dir(); err == nil && name != "" {
		path := kit.DisplayPath(filepath.Join(dir, name))
		target = path + "\n" + path + ".pub"
	}
	m.form = m.form.Set(genTarget, target)
	return m
}

// edited follows a change to the field with the focus.
func (m generateModel) edited() generateModel {
	switch m.form.Focused() {
	case genName:
		m.named = true
	case genAlgo:
		algo := m.algorithm()
		rsa := algo == keys.AlgorithmRSA
		m.form = m.form.Show(genNoBits, !rsa).Show(genBits, rsa)
		if !m.named {
			// Emptied first so the cursor lands at the end of the new name.
			m.form = m.form.Set(genName, "").Set(genName, genDefaultName(algo))
		}
	}
	return m.preview()
}

func (m generateModel) submit() (generateModel, tea.Cmd) {
	m.form = m.form.ClearErrors()
	fail := func(id, text string) (generateModel, tea.Cmd) {
		m.form = m.form.SetError(id, text)
		return m, nil
	}
	opts := keys.GenerateOptions{
		Algorithm:            m.algorithm(),
		Filename:             strings.TrimSpace(m.form.Value(genName)),
		Comment:              strings.TrimSpace(m.form.Value(genComment)),
		AllowEmptyPassphrase: m.form.On(genEmpty),
	}
	if bits := strings.TrimSpace(m.form.Value(genBits)); opts.Algorithm == keys.AlgorithmRSA && bits != "" {
		n, err := strconv.Atoi(bits)
		switch {
		case err != nil:
			return fail(genBits, "bit size must be a number")
		case n < 2048:
			return fail(genBits, keys.ErrBitSizeTooSmall.Error())
		case n > keys.MaxRSABits:
			return fail(genBits, keys.ErrBitSizeTooLarge.Error())
		}
		opts.BitSize = n
	}
	if opts.Filename == "" {
		return fail(genName, "enter a file name")
	}
	dir, err := m.dir()
	if err != nil {
		return fail(genDir, err.Error())
	}
	pass := m.form.Value(genPass)
	switch {
	case pass != m.form.Value(genConfirm):
		return fail(genConfirm, "passphrases do not match")
	case pass == "" && !opts.AllowEmptyPassphrase:
		return fail(genPass, "enter a passphrase, or allow an empty one below")
	}
	opts.Passphrase = []byte(pass)
	return m, runBusy("generating key", func() tea.Msg {
		k, err := app.GenerateKey(dir, opts)
		return generateResultMsg{key: k, err: err}
	})
}

// finish closes the form after a key was made, or shows why none was.
func (m generateModel) finish(res generateResultMsg) (generateModel, tea.Cmd) {
	if res.err != nil {
		field, ok := app.FieldOf(res.err)
		if !ok {
			return m, func() tea.Msg { return errMsg{res.err} }
		}
		m.form = m.form.SetError(string(field), m.errorText(res.err))
		return m, nil
	}
	m.form = m.form.ClearSecrets()
	return m, tea.Sequence(popLayer(), func() tea.Msg { return keyGeneratedMsg{key: res.key} })
}

// errorText words a failure for the line under its field, the reason last
// where it is cut.
func (m generateModel) errorText(err error) string {
	dir, dirErr := m.dir()
	if dirErr != nil {
		return err.Error()
	}
	switch {
	case errors.Is(err, keys.ErrKeyAlreadyExists):
		path := filepath.Join(dir, strings.TrimSpace(m.form.Value(genName)))
		return kit.FitLeft(kit.DisplayPath(path), 36) + " already exists"
	case errors.Is(err, keys.ErrDirNotFound):
		return "no such directory: " + kit.FitLeft(kit.DisplayPath(dir), 30)
	}
	return err.Error()
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m generateModel) setSize(w, h int) screen {
	m.form = m.form.SetSize(w, h)
	return m
}

func (m generateModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	if res, ok := msg.(generateResultMsg); ok {
		return m.finish(res)
	}
	form, event, cmd := m.form.Update(msg)
	m.form = form
	switch event {
	case kit.FormCancel:
		m.form = m.form.ClearSecrets()
		return m, popLayer()
	case kit.FormSubmit:
		return m.submit()
	case kit.FormEdit:
		m = m.edited()
	}
	return m, cmd
}

func (m generateModel) view() string { return m.form.View() }

func (m generateModel) bindings() []key.Binding { return m.form.Keys() }

func (m generateModel) capturing() bool { return true }

func (m generateModel) inputLine(int) string { return "" }

func (m generateModel) summary() string { return "" }

func (m generateModel) refresh(*appData) screen { return m }
