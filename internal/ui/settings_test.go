package ui

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// typePasswords sends keys to the password form and returns what the last one
// asked for.
func typePasswords(m passwordModel, keys ...string) (passwordModel, tea.Cmd) {
	var cmd tea.Cmd
	for _, key := range keys {
		m, cmd = m.update(k(key))
	}
	return m, cmd
}

// busyResult runs the operation cmd starts through runBusy, however long it
// takes, and returns what it found.
func busyResult(t *testing.T, cmd tea.Cmd) tea.Msg {
	t.Helper()
	steps, ok := sequence(runCmd(cmd))
	if !ok || len(steps) != 2 {
		t.Fatal("no operation was started")
	}
	done, ok := steps[1]().(busyDoneMsg)
	if !ok {
		t.Fatal("not a busy operation")
	}
	return done.result
}

// finishBusy runs the operation cmd starts and hands its result to m, returning
// the command that answer asked for.
func finishBusy(t *testing.T, m Model, cmd tea.Cmd) (Model, tea.Cmd) {
	t.Helper()
	next, after := m.Update(busyResult(t, cmd))
	return next.(Model), after
}

// send gives keys to the root model without running what they ask for, and
// returns the command of the last one.
func send(m Model, keys ...string) (Model, tea.Cmd) {
	var cmd tea.Cmd
	for _, key := range keys {
		var next tea.Model
		next, cmd = m.Update(k(key))
		m = next.(Model)
	}
	return m, cmd
}

// enterSSHDir types input into the SSH directory row and presses enter, with
// the check done.
func enterSSHDir(t *testing.T, m settingsModel, input string) (settingsModel, tea.Cmd) {
	t.Helper()
	m, _ = m.update(k("down"))
	m, _ = m.update(k("enter"))
	if !m.editing {
		t.Fatal("enter on the SSH directory should edit it in place")
	}
	m.dirInput.SetValue(input)
	m, cmd := m.update(k("enter"))
	return m.update(busyResult(t, cmd))
}

func TestSettings_ChangePassValidation(t *testing.T) {
	tests := []struct {
		name  string
		keys  []string
		field string
		want  string
	}{
		{"nothing typed", []string{"enter", "enter", "enter", "enter"},
			string(app.FieldCurrentPassword), "current password must not be empty"},
		{"no new password", []string{"old", "enter", "enter", "enter", "enter"},
			string(app.FieldNewPassword), "new password must not be empty"},
		{"mismatch", []string{"old", "enter", "aaa", "enter", "bbb", "enter", "enter"},
			settingsFieldConfirm, "passwords do not match"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, cmd := typePasswords(newPasswordModel("master.key"), tc.keys...)
			if cmd != nil || m.changing {
				t.Fatal("an invalid form must not start a change")
			}
			if got := m.form.Error(tc.field); got != tc.want || m.form.Focused() != tc.field {
				t.Errorf("error under %s = %q (focus on %s), want %q", tc.field, got, m.form.Focused(), tc.want)
			}
			if got := m.form.Value(settingsFieldConfirm); tc.field == settingsFieldConfirm && got != "" {
				t.Errorf("the confirmation should be cleared after a mismatch, got %q", got)
			}
		})
	}
}

func TestSettings_ChangePassCancelClearsSecrets(t *testing.T) {
	m, _ := typePasswords(newPasswordModel("master.key"), "old", "enter", "new", "enter", "new")
	m, cmd := typePasswords(m, "esc")
	if _, ok := runCmd(cmd).(popMsg); !ok {
		t.Fatalf("esc should close the form, got %#v", runCmd(cmd))
	}
	for _, id := range []string{string(app.FieldCurrentPassword), string(app.FieldNewPassword), settingsFieldConfirm} {
		if m.form.Value(id) != "" {
			t.Errorf("%s kept its value", id)
		}
	}
}

// The whole change through the program: a wrong current password goes under its
// field and keeps the rest, the right one closes the form.
func TestSettings_ChangePassword(t *testing.T) {
	m := fullModel(t)
	if _, err := app.InitVault(m.vaultDir, m.masterKeyPath, "old"); err != nil {
		t.Fatal(err)
	}
	m, _ = m.navigate(navigateMsg{to: ScreenSettings})
	m, _ = sendRoot(t, m, "enter")
	topIs[passwordModel](t, m)

	m, cmd := send(m, "nope", "enter", "new", "enter", "new", "enter", "enter")
	m, _ = finishBusy(t, m, cmd)
	form := topIs[passwordModel](t, m).form
	current := string(app.FieldCurrentPassword)
	if form.Error(current) == "" || form.Focused() != current || form.Value(current) != "" {
		t.Fatalf("wrong password: error %q, focus %q, value %q",
			form.Error(current), form.Focused(), form.Value(current))
	}
	if form.Value(string(app.FieldNewPassword)) != "new" || form.Value(settingsFieldConfirm) != "new" {
		t.Error("a wrong current password should not throw the new one away")
	}

	m, cmd = send(m, "old", "enter", "enter", "enter", "enter")
	m, cmd = finishBusy(t, m, cmd)
	m = applyCmd(m, cmd)
	topIs[settingsModel](t, m)
	if m.status.level != statusSuccess || m.status.text != "master password changed" {
		t.Errorf("status = %+v", m.status)
	}
	if _, err := app.UnlockVault(m.vaultDir, m.masterKeyPath, "new"); err != nil {
		t.Errorf("the new password does not open the vault: %v", err)
	}
}

func TestSettings_SSHDirEmpty(t *testing.T) {
	m, cmd := enterSSHDir(t, newSettingsModel("master.key", "/ssh", "/vault"), "")
	if !m.editing || cmd != nil {
		t.Fatal("a refused directory should leave the editor open and change nothing")
	}
	if m.dirErr == nil || !strings.Contains(m.dirErr.Error(), "must not be empty") {
		t.Fatalf("expected empty-dir error; got %v", m.dirErr)
	}
	m, _ = m.update(k("x"))
	if m.dirErr != nil {
		t.Error("typing should clear the error under the row")
	}
}

func TestSettings_SSHDirChangeEmitsMsg(t *testing.T) {
	dir := t.TempDir()
	m, cmd := enterSSHDir(t, newSettingsModel("master.key", "/ssh", "/vault"), dir)
	msg, ok := runCmd(cmd).(settingsSSHDirChangedMsg)
	if !ok || msg.sshDir != dir {
		t.Fatalf("expected SSH-dir-changed msg; got %#v", runCmd(cmd))
	}
	// The row waits for the root to read the directory.
	if m.editing || m.sshDir != "/ssh" {
		t.Errorf("editing = %v, row shows %q", m.editing, m.sshDir)
	}
}

func TestSettings_SSHDirUnchanged(t *testing.T) {
	dir := t.TempDir()
	m, cmd := enterSSHDir(t, newSettingsModel("master.key", dir, "/vault"), dir+string(filepath.Separator))
	if m.editing || cmd != nil {
		t.Errorf("the same directory should just close the editor: editing = %v, cmd = %#v", m.editing, runCmd(cmd))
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
		_, cmd := enterSSHDir(t, newSettingsModel("master.key", "/ssh", "/vault"), input)
		msg, ok := runCmd(cmd).(settingsSSHDirChangedMsg)
		// The temp dir may sit behind a symlink, which Abs keeps as typed.
		if !ok || !sameFile(msg.sshDir, want) {
			t.Errorf("%q saved as %#v, want %q", input, runCmd(cmd), want)
		}
	}
}

func sameFile(a, b string) bool {
	ai, errA := os.Stat(a)
	bi, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ai, bi)
}

// A nonexistent path or a file must be refused under the row and must not
// reach the root, which would blank the key list and save the path.
func TestSettings_SSHDirRejected(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "afile")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ input, want string }{
		{filepath.Join(dir, "nope"), "cannot use directory"},
		{file, "not a directory"},
	} {
		m, cmd := enterSSHDir(t, newSettingsModel("master.key", "/ssh", "/vault"), tc.input)
		if !m.editing || cmd != nil {
			t.Fatalf("%q: editing = %v, msg = %#v", tc.input, m.editing, runCmd(cmd))
		}
		if m.dirErr == nil || !strings.Contains(m.dirErr.Error(), tc.want) {
			t.Errorf("%q: error = %v, want %q", tc.input, m.dirErr, tc.want)
		}
	}
}

func TestSettings_SSHDirErrorShortensHome(t *testing.T) {
	m, _ := enterSSHDir(t, newSettingsModel("master.key", "/ssh", "/vault"), "~/keyward-test-no-such-directory")
	want := filepath.Join("~", "keyward-test-no-such-directory")
	if m.dirErr == nil || !strings.Contains(m.dirErr.Error(), want) {
		t.Errorf("error = %v, want the path as %s", m.dirErr, want)
	}
}

// A path too long for the lines under the row loses its middle, so the reason
// it was refused still shows on the smallest terminal.
func TestSettings_SSHDirLongErrorKeepsCause(t *testing.T) {
	long := "/" + strings.Repeat("no-such-directory/", 14)
	var cause *os.PathError
	if _, err := os.Stat(long); !errors.As(err, &cause) {
		t.Fatalf("stat = %v, want a path error", err)
	}

	next, _ := fullModel(t).Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m, _ := next.(Model).navigate(navigateMsg{to: ScreenSettings})
	m, _ = send(m, "down", "enter", "ctrl+u")
	m = stepType(long)(t, m)
	m, cmd := send(m, "enter")
	m, _ = finishBusy(t, m, cmd)

	view := stripANSI(m.View())
	got := strings.Join(strings.Fields(view), " ")
	if strings.Contains(got, long) || !strings.Contains(got, cause.Err.Error()) {
		t.Errorf("the error should be cut and end with %q:\n%s", cause.Err, view)
	}
}

// While the directory is being edited the row owns the keyboard; esc leaves it
// and does nothing on the list itself.
func TestSettings_SSHDirEditCapturesKeys(t *testing.T) {
	m := fullModel(t)
	m, _ = m.navigate(navigateMsg{to: ScreenSettings})
	m, _ = send(m, "down", "enter")
	if !m.settingsView.editing {
		t.Fatal("enter should edit the SSH directory")
	}
	m, _ = sendRoot(t, m, "tab")
	if m.active != ScreenSettings {
		t.Fatal("tab must not leave the screen while a path is typed")
	}
	m, _ = sendRoot(t, m, "esc")
	if m.settingsView.editing || m.active != ScreenSettings {
		t.Fatalf("esc should only close the editor: editing = %v, screen %v", m.settingsView.editing, m.active)
	}
	m, cmd := send(m, "esc")
	if m.active != ScreenSettings || cmd != nil {
		t.Error("esc on the tab does nothing")
	}
}

// withSecondTheme adds a theme for the length of a test: the theme row has to
// work with more than the one keyward has now.
func withSecondTheme(t *testing.T, names ...string) {
	t.Helper()
	saved, current := kit.Themes, kit.Current()
	t.Cleanup(func() {
		kit.Themes = saved
		applyTheme(current)
	})
	kit.Themes = slices.Clone(saved)
	if len(names) == 0 {
		names = []string{"other"}
	}
	for _, name := range names {
		other := kit.DefaultTheme
		other.Name = name
		kit.Themes = append(kit.Themes, other)
	}
}

func TestSettings_ThemeChoice(t *testing.T) {
	withSecondTheme(t)
	vaultDir := t.TempDir()
	m := newSettingsModel("master.key", "/ssh", vaultDir)
	m, _ = m.update(k("down"))
	m, _ = m.update(k("down"))
	if got := hintsOf(m.bindings()); !strings.Contains(got, "←/→ choose") {
		t.Errorf("hints on the theme row = %q", got)
	}
	for _, step := range []struct{ key, want string }{
		{"right", "other"}, {"right", "default"}, {"left", "other"}, {"enter", "default"}, {"space", "other"},
	} {
		next, cmd := m.update(k(step.key))
		m = next
		if got := kit.Current().Name; got != step.want || th.Name != step.want {
			t.Fatalf("after %s: theme = %q (ui %q), want %q", step.key, got, th.Name, step.want)
		}
		if msg := runCmd(cmd); msg != nil {
			t.Fatalf("saving the theme: %#v", msg)
		}
		if got := app.LoadPrefs(vaultDir).Theme; got != step.want {
			t.Fatalf("after %s: saved theme = %q, want %q", step.key, got, step.want)
		}
	}
}

// Saves run on their own goroutines: an older one finishing last must not put
// the older theme back.
func TestSettings_ThemeSaveOrder(t *testing.T) {
	vaultDir := t.TempDir()
	s := &themeSaver{}
	first, second := s.save(vaultDir, "other"), s.save(vaultDir, "default")
	second()
	first()
	if got := app.LoadPrefs(vaultDir).Theme; got != "default" {
		t.Errorf("saved theme = %q, want the last one chosen", got)
	}
}

// With one theme there is nothing to choose: the hints say so by leaving the
// keys out, and pressing them explains.
func TestSettings_OnlyOneTheme(t *testing.T) {
	if len(kit.Themes) != 1 {
		t.Skip("keyward has more than one theme now")
	}
	m := newSettingsModel("master.key", "/ssh", "/vault")
	if got := hintsOf(m.bindings()); !strings.Contains(got, "enter change") {
		t.Errorf("hints on the password row = %q", got)
	}
	m, _ = m.update(k("G"))
	if got := hintsOf(m.bindings()); strings.Contains(got, "change") || strings.Contains(got, "choose") {
		t.Errorf("hints on the theme row = %q", got)
	}
	_, cmd := m.update(k("right"))
	if msg, ok := runCmd(cmd).(statusMsg); !ok || msg.level != statusNotice {
		t.Errorf("right on the only theme = %#v, want a notice", runCmd(cmd))
	}
}

func TestSettings_View(t *testing.T) {
	m := newSettingsModel("master.key", "/ssh", "/vault").setSize(78, 17).(settingsModel)
	view := stripANSI(m.view())
	for _, want := range []string{"── Vault", "Master password     change", "SSH directory       /ssh",
		"Vault directory     /vault", "── Appearance", "Theme", "keyward " + Version} {
		if !strings.Contains(view, want) {
			t.Errorf("view lacks %q:\n%s", want, view)
		}
	}
}

// The accent colour marks the cursor's row and nothing else, whatever the
// number of themes.
func TestSettings_AccentOnlyUnderTheCursor(t *testing.T) {
	profile := lipgloss.ColorProfile()
	t.Cleanup(func() { lipgloss.SetColorProfile(profile) })
	lipgloss.SetColorProfile(0) // termenv.TrueColor, termenv is only an indirect dependency

	seq, _, _ := strings.Cut(lipgloss.NewStyle().Foreground(kit.Current().Accent).Render("x"), "x")
	accent := strings.Trim(seq, "\x1b[m")
	if accent == "" {
		t.Fatal("no colour to look for")
	}
	check := func(t *testing.T) {
		m := newSettingsModel("master.key", "/ssh", "/vault").setSize(78, 17).(settingsModel)
		for row := range settingCount {
			var accented []string
			for _, l := range strings.Split(m.view(), "\n") {
				if strings.Contains(l, accent) {
					accented = append(accented, stripANSI(l))
				}
			}
			if len(accented) != 1 || !strings.HasPrefix(accented[0], "▎") {
				t.Errorf("cursor on row %d: accented lines = %q", row, accented)
			}
			m, _ = m.update(k("down"))
		}
	}

	t.Run("one theme", check)
	t.Run("two themes", func(t *testing.T) {
		withSecondTheme(t)
		check(t)
	})
}

func TestSettings_FitsTheTerminal(t *testing.T) {
	to := stepGoTo(ScreenSettings)
	// submit presses enter and lets the operation it starts finish.
	submit := func(t *testing.T, m Model) Model {
		m, cmd := send(m, "enter")
		m, _ = finishBusy(t, m, cmd)
		return m
	}
	// running presses enter and leaves the operation running.
	running := func(t *testing.T, m Model) Model {
		m, cmd := send(m, "enter")
		steps, ok := sequence(runCmd(cmd))
		if !ok {
			t.Fatal("no operation was started")
		}
		next, _ := m.Update(steps[0]())
		return next.(Model)
	}
	long := "/" + strings.Repeat("no-such-directory/", 8)
	themes := func(t *testing.T, m Model) Model {
		withSecondTheme(t, "dark", "light", "contrast", "a-theme-with-a-long-name", "and-one-more-long-name")
		return m
	}

	checkFrameModes(t, []frameMode{
		{"settings", to},
		{"ssh dir edit", stepThen(to, stepKeys("down", "enter"))},
		{"ssh dir error", stepThen(to, stepKeys("down", "enter", "ctrl+u"), stepType(long), submit)},
		{"password form errors", stepThen(to, stepKeys("enter", "enter", "enter", "enter", "enter"))},
		{"password changing", stepThen(to, stepKeys("enter"), stepType("a"), stepKeys("enter"), stepType("b"),
			stepKeys("enter"), stepType("b"), stepKeys("enter"), running)},
		{"theme row", stepThen(to, stepKeys("G"))},
		{"theme row with many themes", stepThen(themes, to, stepKeys("G"))},
	})
}
