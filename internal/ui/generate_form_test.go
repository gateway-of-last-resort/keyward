package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
)

// keysPress feeds keys to a screen of the SSH Keys tab, returning it with the
// command of the last key.
func keysPress[S screen](t *testing.T, s S, keys ...string) (S, tea.Cmd) {
	t.Helper()
	var cmd tea.Cmd
	for _, key := range keys {
		next, c := s.handle(k(key))
		s, cmd = next.(S), c
	}
	return s, cmd
}

// genSet types value into field id in place of what it holds.
func genSet(t *testing.T, m generateModel, id, value string) generateModel {
	t.Helper()
	m.form = m.form.Focus(id)
	next, _ := m.handle(tea.KeyMsg{Type: tea.KeyCtrlU})
	if value != "" {
		next, _ = next.handle(k(value))
	}
	return next.(generateModel)
}

// genChoose presses key on field id.
func genChoose(t *testing.T, m generateModel, id, key string) generateModel {
	t.Helper()
	m.form = m.form.Focus(id)
	m, _ = keysPress(t, m, key)
	return m
}

// The bit size field exists only for RSA, so for Ed25519 the focus steps over it.
func TestGenerate_FocusSkipsBitSizeForEd25519(t *testing.T) {
	m := newGenerateModel(t.TempDir())
	m, _ = keysPress(t, m, "down")
	if got := m.form.Focused(); got != genName {
		t.Fatalf("down from Algorithm: focus = %q, want the file name", got)
	}
	m, _ = keysPress(t, m, "up", "right", "down")
	if got := m.form.Focused(); got != genBits {
		t.Fatalf("RSA, down from Algorithm: focus = %q, want the bit size", got)
	}
}

func TestGenerate_BitSizeShownForRSAOnly(t *testing.T) {
	m := newGenerateModel(t.TempDir())
	m.form = m.form.SetSize(100, 40)
	if v := m.view(); !strings.Contains(v, "(rsa only)") || strings.Contains(v, "4096") {
		t.Fatalf("ed25519 has no bit size to choose:\n%s", v)
	}
	m = genChoose(t, m, genAlgo, "right")
	if v := m.view(); strings.Contains(v, "(rsa only)") || !strings.Contains(v, "4096") {
		t.Fatalf("RSA should offer a bit size:\n%s", v)
	}
}

// The file name follows the algorithm until the user types one.
func TestGenerate_FileNameFollowsTheAlgorithm(t *testing.T) {
	m := newGenerateModel(t.TempDir())
	want := func(name string) {
		t.Helper()
		if got := m.form.Value(genName); got != name {
			t.Fatalf("file name = %q, want %q", got, name)
		}
	}
	want("id_ed25519")
	m = genChoose(t, m, genAlgo, "right")
	want("id_rsa")
	m = genChoose(t, m, genAlgo, "left")
	want("id_ed25519")
	m = genChoose(t, m, genAlgo, "right")
	m = genChoose(t, m, genName, "_2") // typed at the end of the new default
	want("id_rsa_2")
	m = genChoose(t, m, genAlgo, "left")
	want("id_rsa_2")
}

func TestGenerate_RSABitSizeMustBeANumber(t *testing.T) {
	m := genChoose(t, newGenerateModel(t.TempDir()), genAlgo, "right")
	m = genSet(t, m, genBits, "big")
	got, cmd := m.submit()
	if cmd != nil || !strings.Contains(got.form.Error(genBits), "must be a number") {
		t.Fatalf("error = %q, cmd nil = %v", got.form.Error(genBits), cmd == nil)
	}
}

func TestGenerate_EscClearsThePassphrase(t *testing.T) {
	m := genSet(t, newGenerateModel(t.TempDir()), genPass, "secret")
	m = genSet(t, m, genConfirm, "secret")
	m, cmd := keysPress(t, m, "esc")
	if _, ok := runCmd(cmd).(popMsg); !ok {
		t.Fatalf("esc should close the form, got %T", runCmd(cmd))
	}
	if m.form.Value(genPass) != "" || m.form.Value(genConfirm) != "" {
		t.Error("the passphrase stayed in the closed form")
	}
}

// The field IDs app.GenerateKey blames must exist in the form.
func TestGenerate_FieldIDsMatchTheApp(t *testing.T) {
	m := genChoose(t, newGenerateModel(t.TempDir()), genAlgo, "right")
	for _, f := range []app.Field{app.FieldFilename, app.FieldDirectory, app.FieldBits} {
		if got := m.form.SetError(string(f), "x").Error(string(f)); got != "x" {
			t.Errorf("the form has no field %q", f)
		}
	}
}
