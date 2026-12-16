package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// entryModel is the program before the vault is open: on the unlock screen when
// password is set, on first-run setup otherwise.
func entryModel(t *testing.T, password string) Model {
	t.Helper()
	dir := t.TempDir()
	sshDir := filepath.Join(dir, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	vaultDir := filepath.Join(dir, ".keyward")
	if password != "" {
		if _, err := app.InitVault(vaultDir, filepath.Join(vaultDir, "master.key"), password); err != nil {
			t.Fatal(err)
		}
	}
	m := New(nil, nil, audit.AuditReport{}, sshDir, vaultDir)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	return next.(Model)
}

// open submits what was typed with enter, finishes the work and lets the
// program act on the answer.
func open(t *testing.T, m Model, keys ...string) Model {
	t.Helper()
	m, cmd := send(m, keys...)
	m, cmd = finishBusy(t, m, cmd)
	return applyCmd(m, cmd)
}

func TestSetup_Validation(t *testing.T) {
	tests := []struct {
		name  string
		keys  []string
		field string
		want  string
	}{
		{"nothing typed", []string{"enter", "enter", "enter"}, fieldMasterPassword, "password must not be empty"},
		{"mismatch", []string{"hunter2", "tab", "nope", "enter", "enter"}, fieldConfirmPassword, "passwords do not match"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, cmd := send(entryModel(t, ""), tc.keys...)
			if cmd != nil || m.setupView.submitting {
				t.Fatal("an invalid form must not create a vault")
			}
			form := m.setupView.form
			if got := form.Error(tc.field); got != tc.want || form.Focused() != tc.field {
				t.Errorf("error under %s = %q (focus on %s), want %q", tc.field, got, form.Focused(), tc.want)
			}
			if tc.field == fieldConfirmPassword && form.Value(fieldConfirmPassword) != "" {
				t.Error("the confirmation should be cleared after a mismatch")
			}
			if !strings.Contains(stripANSI(m.View()), "✗ "+tc.want) {
				t.Errorf("the view does not show the error:\n%s", m.View())
			}
		})
	}
}

func TestSetup_KeysAndHints(t *testing.T) {
	m := entryModel(t, "")
	for _, step := range []struct{ key, focus, enter string }{
		{"tab", fieldConfirmPassword, "enter next"},
		{"shift+tab", fieldMasterPassword, "enter next"},
		{"down", fieldConfirmPassword, "enter next"},
		{"enter", fieldSubmit, "enter create vault"},
		{"up", fieldConfirmPassword, "enter next"},
		{"esc", fieldConfirmPassword, "enter next"},
	} {
		m, _ = send(m, step.key)
		hints := hintsOf(m.setupView.bindings())
		if got := m.setupView.form.Focused(); got != step.focus || !strings.Contains(hints, step.enter) {
			t.Errorf("after %s: focus %q, hints %q; want %q and %q", step.key, got, hints, step.focus, step.enter)
		}
		if !strings.Contains(hints, "ctrl+c quit") || strings.Contains(hints, "esc") {
			t.Errorf("after %s: hints = %q", step.key, hints)
		}
	}
}

func TestSetup_CreatesVault(t *testing.T) {
	m, cmd := send(entryModel(t, ""), "secret", "enter", "secret", "enter", "enter")
	if !m.setupView.submitting || m.setupView.form.Value(fieldMasterPassword) != "" {
		t.Fatal("submitting should mark the work as running and drop the password from the form")
	}
	if _, again := send(m, "enter"); again != nil {
		t.Error("a second enter started another vault")
	}
	m, cmd = finishBusy(t, m, cmd)
	m = applyCmd(m, cmd)
	if m.active != ScreenKeys || m.store == nil {
		t.Fatalf("screen = %v, store = %v, status = %+v", m.active, m.store, m.status)
	}
	if _, err := app.UnlockVault(m.vaultDir, m.masterKeyPath, "secret"); err != nil {
		t.Errorf("the password does not open the new vault: %v", err)
	}
}

// A failure that is not about what was typed is too long for the form and goes
// to the message area.
func TestSetup_FailureGoesToMessageArea(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := New(nil, nil, audit.AuditReport{}, t.TempDir(), filepath.Join(blocked, ".keyward"))
	next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m = open(t, next.(Model), "secret", "enter", "secret", "enter", "enter")
	if m.active != ScreenSetup || m.status.level != statusError || m.status.text == "" {
		t.Fatalf("screen = %v, status = %+v", m.active, m.status)
	}
	if m.setupView.submitting || m.setupView.form.Focused() != fieldMasterPassword {
		t.Error("the form should be ready for another try")
	}
}

func TestUnlock_EmptyPassword(t *testing.T) {
	m, cmd := send(entryModel(t, "secret"), "enter")
	if cmd != nil || m.unlockView.form.Error(fieldMasterPassword) != "password must not be empty" {
		t.Fatalf("error = %q, cmd = %#v", m.unlockView.form.Error(fieldMasterPassword), runCmd(cmd))
	}
}

func TestUnlock_WrongThenRightPassword(t *testing.T) {
	m := entryModel(t, "secret")
	m = open(t, m, "wrong", "enter")
	if m.active != ScreenUnlock || m.unlockView.unlocking {
		t.Fatalf("screen = %v, unlocking = %v", m.active, m.unlockView.unlocking)
	}
	view := stripANSI(m.View())
	if !strings.Contains(view, "✗ wrong master password") || strings.Contains(view, "•") {
		t.Fatalf("want the error under an empty field:\n%s", view)
	}
	m, _ = send(m, "s")
	if m.unlockView.form.Error(fieldMasterPassword) != "" {
		t.Error("typing should clear the error")
	}
	m = open(t, m, "ecret", "enter")
	if m.active != ScreenKeys {
		t.Fatalf("screen = %v, status = %+v", m.active, m.status)
	}
}

func TestUnlock_Button(t *testing.T) {
	m := open(t, entryModel(t, "secret"), "secret", "tab", "enter")
	if m.active != ScreenKeys {
		t.Fatalf("[ Unlock ] did not open the vault: screen = %v", m.active)
	}
}

func TestUnlock_DamagedKeyGoesToMessageArea(t *testing.T) {
	m := entryModel(t, "secret")
	if err := os.WriteFile(m.masterKeyPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	m = open(t, m, "secret", "enter")
	if m.status.level != statusError || !strings.Contains(m.status.text, "corrupted") {
		t.Fatalf("status = %+v", m.status)
	}
}

// The spinner takes two rows from the body; the form stays where it was.
func TestUnlock_SpinnerDoesNotMoveTheForm(t *testing.T) {
	row := func(view, text string) int {
		return slices.IndexFunc(strings.Split(stripANSI(view), "\n"), func(l string) bool {
			return strings.Contains(l, text)
		})
	}
	for height := 24; height < 34; height++ {
		m := entryModel(t, "secret")
		next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: height})
		m = next.(Model)
		before := row(m.View(), "Unlock the vault")

		m, cmd := send(m, "secret", "enter")
		steps, ok := sequence(runCmd(cmd))
		if !ok {
			t.Fatal("unlock did not start an operation")
		}
		next, _ = m.Update(steps[0]())
		view := next.(Model).View()
		if !strings.Contains(view, "unlocking the vault…") {
			t.Fatalf("no spinner:\n%s", view)
		}
		if after := row(view, "Unlock the vault"); after != before {
			t.Fatalf("height %d: title moved from row %d to %d", height, before, after)
		}
	}
}

func TestEntry_ButtonCentredUnderTheHeading(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {140, 40}} {
		for _, screen := range []struct{ name, password, title, button string }{
			{"setup", "", "Create your vault", "Create vault"},
			{"unlock", "secret", "Unlock the vault", "Unlock"},
		} {
			t.Run(fmt.Sprintf("%dx%d/%s", size[0], size[1], screen.name), func(t *testing.T) {
				next, _ := entryModel(t, screen.password).Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
				view := stripANSI(next.(Model).View())
				// middle is twice the middle column of text, on the line that
				// holds nothing else inside the frame.
				middle := func(text string) int {
					t.Helper()
					for _, l := range strings.Split(view, "\n") {
						before, after, ok := strings.Cut(strings.Trim(l, "│"), text)
						if ok && strings.TrimSpace(before+after) == "" {
							return 2*kit.Width(before) + kit.Width(text)
						}
					}
					t.Fatalf("no line with only %q:\n%s", text, view)
					return 0
				}
				if d := middle(screen.button) - middle(screen.title); d < -2 || d > 2 {
					t.Errorf("button is %d half cells off the heading's middle:\n%s", d, view)
				}
			})
		}
	}
}

func TestEntry_FitsTheTerminal(t *testing.T) {
	failed := vaultErrMsg{fmt.Errorf("cannot open the vault: %s", strings.Repeat("a long reason ", 30))}
	for _, size := range frameSizes {
		for _, screen := range []struct{ name, password, title string }{
			{"setup", "", "Create your vault"},
			{"unlock", "secret", "Unlock the vault"},
		} {
			t.Run(fmt.Sprintf("%dx%d/%s", size[0], size[1], screen.name), func(t *testing.T) {
				m := entryModel(t, screen.password)
				next, _ := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
				m = next.(Model)
				check := func(m Model) {
					t.Helper()
					assertFrameFits(t, m, size)
					view := stripANSI(m.View())
					if !strings.Contains(view, screen.title) || !strings.Contains(view, "Master password") {
						t.Errorf("title or field missing:\n%s", view)
					}
					if strings.Count(view, "Keyward") != 1 {
						t.Errorf("the name belongs to the header only:\n%s", view)
					}
				}
				check(m)
				empty, _ := send(m, "enter", "enter", "enter")
				check(empty)
				long, _ := send(m, strings.Repeat("x", 200))
				check(long)
				next, cmd := long.Update(failed)
				check(applyCmd(next.(Model), cmd))
			})
		}
	}
}
