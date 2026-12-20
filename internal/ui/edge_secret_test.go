package ui

import (
	"regexp"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// edgeSecretFields opens every password field with the focus on it. The first
// three are unlock, setup and the master password change.
func edgeSecretFields() []edgeMode {
	focusOn := func(t *testing.T, m Model, want string) Model {
		t.Helper()
		for range 12 {
			if f, ok := edgeForm(m); ok && f.Focused() == want {
				return m
			}
			m = edgeKeys(t, m, "down")
		}
		t.Fatalf("field %q is not reached", want)
		return m
	}
	return []edgeMode{
		{name: "unlock", do: func(t *testing.T, m Model) Model {
			m.active = ScreenUnlock
			m.unlockView = newUnlockModel(m.vaultDir, m.vaultDir+"/master.key")
			return edgeResize(m, m.width, m.height)
		}},
		{name: "setup", do: func(t *testing.T, m Model) Model {
			m.active = ScreenSetup
			m.setupView = newSetupModel(m.vaultDir, m.vaultDir+"/master.key")
			return edgeResize(m, m.width, m.height)
		}},
		{name: "change password", do: edgeOn(ScreenSettings, "enter")},
		{name: "new passphrase", do: func(t *testing.T, m Model) Model {
			return focusOn(t, edgeKeys(t, m, "a"), genPass)
		}},
		{name: "rotate passphrase", do: edgeOn(ScreenKeys, "enter", "r", "down")},
		{name: "agent passphrase", do: edgeAgentForm},
	}
}

func TestEdge_LongSecretIsNeverDrawnInClear(t *testing.T) {
	const secret = "correct-horse-battery-staple-wrench-orbit-lantern-pickle-magnet"
	w := edgeNewWorld(t, "")
	w.key(t, "id_ed25519", "me")
	for _, field := range edgeSecretFields() {
		for _, width := range []int{80, 100, 220} {
			m := edgeType(t, field.do(t, w.open(t, width, 24, nil)), secret)
			view := stripANSI(m.View())
			for i := 0; i+8 <= len(secret); i++ {
				if strings.Contains(view, secret[i:i+8]) {
					t.Errorf("%s at %d columns shows part of the secret:\n%s", field.name, width, view)
					break
				}
			}
		}
	}
}

// Wide characters are masked by cells, not by runes, at every length.
func TestEdge_WidePasswordsStayInsideTheFrame(t *testing.T) {
	w := edgeNewWorld(t, "")
	w.key(t, "id_ed25519", "me")
	for _, ch := range []string{"中", "🔑"} {
		for _, field := range edgeSecretFields() {
			m := field.do(t, w.open(t, 80, 24, nil))
			var broken []int
			for n := 1; n <= 60; n++ {
				next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(ch)})
				m = next.(Model)
				if strings.Contains(m.View(), ch) {
					t.Fatalf("%s: %d characters of %q show in clear", field.name, n, ch)
				}
				if len(edgeFrame(m, 80, 24)) > 0 {
					broken = append(broken, n)
				}
			}
			if len(broken) > 0 {
				t.Errorf("%s, %q: the frame breaks from %d to %d characters", field.name, ch, broken[0], broken[len(broken)-1])
			}
		}
	}
}

func TestEdge_PasswordCursorIsVisible(t *testing.T) {
	old := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(0) // termenv.TrueColor, termenv is only an indirect dependency
	t.Cleanup(func() { lipgloss.SetColorProfile(old) })

	reverse := regexp.MustCompile("\x1b\\[(\\d+;)*7(;\\d+)*m")
	w := edgeNewWorld(t, "")
	w.key(t, "id_ed25519", "me")
	for _, field := range edgeSecretFields() {
		for _, width := range []int{80, 220} {
			m := field.do(t, w.open(t, width, 24, nil))
			for _, n := range []int{1, 31, 22, 66} {
				next, _ := edgeKeys(t, m, "end").Update(edgePaste(strings.Repeat("s", n)))
				m = next.(Model)
				for _, key := range []string{"end", "left", "home", "right"} {
					shown := false
					for _, l := range strings.Split(edgeKeys(t, m, key).View(), "\n") {
						shown = shown || (strings.Contains(l, "•") && reverse.MatchString(l))
					}
					if !shown {
						t.Errorf("%s, width %d, %d more characters, %s: no cursor in the field", field.name, width, n, key)
						return
					}
				}
			}
		}
	}
}
