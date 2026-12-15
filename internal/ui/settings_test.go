package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func enterChangePass(m settingsModel) settingsModel {
	m, _ = m.updateMenu(k("enter")) // cursor 0 -> change password
	return m
}

func TestSettings_ChangePassMismatch(t *testing.T) { // §10.4
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m = enterChangePass(m)
	m, _ = m.update(k("old"))
	m, _ = m.update(k("enter")) // -> new
	m, _ = m.update(k("aaa"))
	m, _ = m.update(k("enter")) // -> conf
	m, _ = m.update(k("bbb"))
	m, _ = m.update(k("enter")) // submit
	if m.formErr == nil || !strings.Contains(m.formErr.Error(), "do not match") {
		t.Fatalf("expected mismatch; got %v", m.formErr)
	}
}

func TestSettings_ChangePassEmptyFields(t *testing.T) { // §10.5
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m = enterChangePass(m)
	got, _ := m.submitChangePass()
	if got.formErr == nil || !strings.Contains(got.formErr.Error(), "current password") {
		t.Fatalf("expected current-password error; got %v", got.formErr)
	}

	m2 := enterChangePass(newSettingsModel("master.key", "/ssh", "/vault"))
	m2, _ = m2.update(k("old")) // fill old only
	got2, _ := m2.submitChangePass()
	if got2.formErr == nil || !strings.Contains(got2.formErr.Error(), "new password") {
		t.Fatalf("expected new-password error; got %v", got2.formErr)
	}
}

func TestSettings_SSHDirEmpty(t *testing.T) { // §10.10
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m, _ = m.updateMenu(k("down"))  // cursor -> SSH directory
	m, _ = m.updateMenu(k("enter")) // open editor
	m.sshDirInput.SetValue("")
	m, _ = m.update(k("enter"))
	if m.formErr == nil || !strings.Contains(m.formErr.Error(), "must not be empty") {
		t.Fatalf("expected empty-dir error; got %v", m.formErr)
	}
}

func TestSettings_SSHDirChangeEmitsMsg(t *testing.T) { // §10.9
	dir := t.TempDir() // must be a real, existing directory to pass validation
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m, _ = m.updateMenu(k("down"))
	m, _ = m.updateMenu(k("enter"))
	m.sshDirInput.SetValue(dir)
	_, cmd := m.update(k("enter"))
	msg, ok := runCmd(cmd).(settingsSSHDirChangedMsg)
	if !ok || msg.sshDir != dir {
		t.Fatalf("expected SSH-dir-changed msg; got %#v", runCmd(cmd))
	}
}

// The TUI has no shell to expand ~, and the SSH dir is persisted and read back
// at the next start from another working directory, so both "~/x" and a
// relative "x" must be turned into an absolute path before they are used.
func TestSettings_SSHDirExpandsTildeAndRelative(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	want := filepath.Join(home, "ssh2")
	if err := os.Mkdir(want, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(home)

	for _, input := range []string{"~/ssh2", "ssh2"} {
		m := newSettingsModel("master.key", "/ssh", "/vault")
		m, _ = m.updateMenu(k("down"))
		m, _ = m.updateMenu(k("enter"))
		m.sshDirInput.SetValue(input)
		m, cmd := m.update(k("enter"))
		if m.formErr != nil {
			t.Fatalf("%q rejected: %v", input, m.formErr)
		}
		msg, ok := runCmd(cmd).(settingsSSHDirChangedMsg)
		if !ok || msg.sshDir != want {
			t.Errorf("%q saved as %#v, want %q", input, runCmd(cmd), want)
		}
	}
}

// The SSH directory is edited inline in the menu (no separate screen): enter
// starts editing and marks the model busy so global tab/q are suppressed; esc
// cancels back to the menu without navigating away.
func TestSettings_SSHDirInlineEditCancel(t *testing.T) {
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m, _ = m.updateMenu(k("down"))  // cursor -> SSH directory
	m, _ = m.updateMenu(k("enter")) // start inline edit
	if !m.editingSSHDir {
		t.Fatal("enter on SSH directory should start inline edit")
	}
	if m.step != settingsMenu {
		t.Fatalf("inline edit must stay on the menu step; got %v", m.step)
	}
	if !m.isBusy() {
		t.Fatal("inline edit should mark settings busy so tab/q are suppressed")
	}
	m, cmd := m.update(k("esc"))
	if m.editingSSHDir || m.isBusy() {
		t.Fatal("esc should cancel inline edit and clear busy")
	}
	if cmd != nil {
		if _, ok := runCmd(cmd).(navigateMsg); ok {
			t.Fatal("esc that only cancels inline edit must not navigate away")
		}
	}
}

// A nonexistent path must be rejected in the form and must NOT emit a
// dir-changed message; otherwise the key list would be blanked and a bad
// path persisted to prefs.
func TestSettings_SSHDirNonexistentRejected(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope")
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m, _ = m.updateMenu(k("down"))
	m, _ = m.updateMenu(k("enter"))
	m.sshDirInput.SetValue(missing)
	m2, cmd := m.update(k("enter"))
	if m2.formErr == nil {
		t.Fatal("expected form error for nonexistent SSH dir")
	}
	if msg := runCmd(cmd); msg != nil {
		t.Fatalf("nonexistent dir must not emit a message; got %#v", msg)
	}
}

// A path that exists but is a file (not a directory) must also be rejected.
func TestSettings_SSHDirNotADirectoryRejected(t *testing.T) {
	file := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m, _ = m.updateMenu(k("down"))
	m, _ = m.updateMenu(k("enter"))
	m.sshDirInput.SetValue(file)
	m2, cmd := m.update(k("enter"))
	if m2.formErr == nil || !strings.Contains(m2.formErr.Error(), "not a directory") {
		t.Fatalf("expected not-a-directory error; got %v", m2.formErr)
	}
	if msg := runCmd(cmd); msg != nil {
		t.Fatalf("file path must not emit a message; got %#v", msg)
	}
}
