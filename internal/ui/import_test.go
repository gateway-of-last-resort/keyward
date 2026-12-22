package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/keys"
)

// importSource returns an empty SSH directory and the path of an unencrypted
// key outside it.
func importSource(t *testing.T) (sshDir, src string) {
	t.Helper()
	from := t.TempDir()
	if _, err := keys.GenerateKeys(from, keys.GenerateOptions{
		Algorithm: keys.AlgorithmEd25519, Filename: "id_old", AllowEmptyPassphrase: true,
	}); err != nil {
		t.Fatalf("setup key: %v", err)
	}
	return t.TempDir(), filepath.Join(from, "id_old")
}

// importType types path into the path field in place of what it holds.
func importType(t *testing.T, m importModel, path string) importModel {
	t.Helper()
	m.form = m.form.Focus(importPath).SetSize(120, 30)
	next, _ := m.handle(tea.KeyMsg{Type: tea.KeyCtrlU})
	next, _ = next.handle(k(path))
	return next.(importModel)
}

// importRun submits the form, runs the import and hands the result back.
func importRun(t *testing.T, m importModel) (importModel, tea.Cmd) {
	t.Helper()
	m, cmd := m.submit()
	next, cmd := m.handle(keysFormResult(t, cmd))
	return next.(importModel), cmd
}

// importClosed checks that cmd closes the form and then reports a key.
func importClosed(t *testing.T, cmd tea.Cmd) keys.Key {
	t.Helper()
	steps, ok := sequence(runCmd(cmd))
	if !ok || len(steps) != 2 {
		t.Fatal("an import should close the form, then report the key")
	}
	if _, ok := steps[0]().(popMsg); !ok {
		t.Error("the form did not close")
	}
	msg, ok := steps[1]().(keyImportedMsg)
	if !ok {
		t.Fatal("no key reported")
	}
	return msg.key
}

// The whole flow through the root: a clash comes back under the path, and after
// the toggle the form closes with the key in the list.
func TestImport_ThroughTheRoot(t *testing.T) {
	_, src := importSource(t)
	m := fullModel(t)
	m.keys = nil
	m = m.refreshAll()
	if err := os.WriteFile(filepath.Join(m.sshDir, "id_old"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}

	m, _ = sendRoot(t, m, "i")
	m, _ = sendRoot(t, m, src)
	m, _ = sendRoot(t, m, "enter") // to the button
	m = press(t, m, "enter")
	if f := topIs[importModel](t, m); !strings.Contains(f.form.Error(importPath), "already exists") {
		t.Fatalf("error = %q, status %q", f.form.Error(importPath), m.status.text)
	}

	m, _ = sendRoot(t, m, "space") // tick the toggle, which has the focus
	m, _ = sendRoot(t, m, "down")
	m = press(t, m, "enter")
	topIs[keyListModel](t, m)
	if len(m.keyList.items) != 1 || keysSelected(m.keyList) != "id_old" {
		t.Fatalf("list after importing: %d keys, status %q", len(m.keyList.items), m.status.text)
	}
}

// Enter on the path moves to the button, enter there imports.
func TestImport_EmptyPathIsRefused(t *testing.T) {
	m := newImportModel(t.TempDir())
	m, cmd := keysPress(t, m, "enter", "enter")
	if cmd != nil || !strings.Contains(m.form.Error(importPath), "enter the path") {
		t.Fatalf("error = %q", m.form.Error(importPath))
	}
}

func TestImport_CopiesTheKeyAndCloses(t *testing.T) {
	sshDir, src := importSource(t)
	m := importType(t, newImportModel(sshDir), src)
	_, cmd := importRun(t, m)

	if got := importClosed(t, cmd); got.PrivateKeyPath != filepath.Join(sshDir, "id_old") {
		t.Errorf("imported to %q", got.PrivateKeyPath)
	}
	for _, name := range []string{"id_old", "id_old.pub"} {
		if _, err := os.Stat(filepath.Join(sshDir, name)); err != nil {
			t.Errorf("%s not copied: %v", name, err)
		}
	}
}

// An existing key is replaced only after the toggle that the first attempt
// brings up has been ticked.
func TestImport_OverwriteNeedsTheToggle(t *testing.T) {
	sshDir, src := importSource(t)
	if err := os.WriteFile(filepath.Join(sshDir, "id_old"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := importType(t, newImportModel(sshDir), src)
	if strings.Contains(m.view(), "replace the key") {
		t.Fatal("no toggle before there is anything to overwrite")
	}

	for range 2 {
		var cmd tea.Cmd
		m, cmd = importRun(t, m)
		if cmd != nil || !strings.Contains(m.form.Error(importPath), "already exists") {
			t.Fatalf("error = %q", m.form.Error(importPath))
		}
		if m.form.Focused() != importOverwrite || m.form.On(importOverwrite) {
			t.Fatalf("focus = %q, ticked = %v", m.form.Focused(), m.form.On(importOverwrite))
		}
	}
	if data, _ := os.ReadFile(filepath.Join(sshDir, "id_old")); string(data) != "mine" {
		t.Fatal("overwritten without being asked to")
	}

	m, _ = keysPress(t, m, "space")
	_, cmd := importRun(t, m)
	importClosed(t, cmd)
	if data, _ := os.ReadFile(filepath.Join(sshDir, "id_old")); string(data) == "mine" {
		t.Error("not overwritten")
	}
}

// Another path has not clashed with anything, so it starts unconfirmed.
func TestImport_NewPathForgetsTheOverwrite(t *testing.T) {
	sshDir, src := importSource(t)
	if err := os.WriteFile(filepath.Join(sshDir, "id_old"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, _ := importRun(t, importType(t, newImportModel(sshDir), src))
	m, _ = keysPress(t, m, "space")

	m = importType(t, m, src+"x")
	if m.conflict || m.form.On(importOverwrite) || strings.Contains(m.view(), "replace the key") {
		t.Fatalf("conflict = %v, ticked = %v", m.conflict, m.form.On(importOverwrite))
	}
	if m.form.Focused() != importPath {
		t.Errorf("typing moved the focus to %q", m.form.Focused())
	}
}

func TestImport_ErrorsShowUnderThePath(t *testing.T) {
	sshDir, src := importSource(t)
	from := filepath.Dir(src)

	junk := filepath.Join(from, "junk")
	if err := os.WriteFile(junk, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A .pub that belongs to some other key.
	writeKeyPair(t, from, "other", nil)
	other, err := os.ReadFile(filepath.Join(from, "other.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src+".pub", other, 0o600); err != nil {
		t.Fatal(err)
	}

	for path, want := range map[string]string{
		filepath.Join(from, "missing"): "no such file",
		junk:                           "not an SSH private key",
		src:                            "belongs to another key",
	} {
		m, cmd := importRun(t, importType(t, newImportModel(sshDir), path))
		if cmd != nil || !strings.Contains(m.form.Error(importPath), want) {
			t.Errorf("%s: error = %q, want %q", filepath.Base(path), m.form.Error(importPath), want)
		}
	}
}
