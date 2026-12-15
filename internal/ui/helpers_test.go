package ui

// Headless TUI tests drive the Bubble Tea sub-models' update/view methods
// directly with synthesised key messages and assert on the resulting state;
// no terminal is involved.

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/crypto/ssh"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
)

// k builds a tea.KeyMsg whose String() matches what the update funcs switch on.
func k(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "shift+tab":
		return tea.KeyMsg{Type: tea.KeyShiftTab}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "left":
		return tea.KeyMsg{Type: tea.KeyLeft}
	case "right":
		return tea.KeyMsg{Type: tea.KeyRight}
	case "backspace":
		return tea.KeyMsg{Type: tea.KeyBackspace}
	case "space", " ":
		return tea.KeyMsg{Type: tea.KeySpace}
	case "ctrl+s":
		return tea.KeyMsg{Type: tea.KeyCtrlS}
	default:
		return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
	}
}

// runCmd executes a tea.Cmd and returns its message (nil for a nil cmd).
func runCmd(cmd tea.Cmd) tea.Msg {
	if cmd == nil {
		return nil
	}
	return cmd()
}

// applyCmd runs cmd (one level of a batch) and feeds each resulting message back
// into m. Commands those updates return are dropped: the fade timer sleeps for
// statusTimeout and no test needs it to fire.
func applyCmd(m Model, cmd tea.Cmd) Model {
	msgs := []tea.Msg{runCmd(cmd)}
	if batch, ok := msgs[0].(tea.BatchMsg); ok {
		msgs = msgs[:0]
		for _, c := range batch {
			msgs = append(msgs, runCmd(c))
		}
	}
	for _, msg := range msgs {
		if msg != nil {
			next, _ := m.Update(msg)
			m = next.(Model)
		}
	}
	return m
}

// sendRoot feeds a key into the root Model and, if the resulting command is a
// single navigateMsg, applies it so the active screen actually switches.
func sendRoot(t *testing.T, m Model, key string) (Model, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(k(key))
	m = next.(Model)
	if cmd != nil {
		if nav, ok := cmd().(navigateMsg); ok {
			n2, _ := m.Update(nav)
			return n2.(Model), nil
		}
	}
	return m, cmd
}

// fullModel builds a realistically-constructed root Model via New (the same
// constructor cmd/keyward uses), sized and landed on the Keys screen, so a test
// can drive the whole program instead of an isolated sub-model.
func fullModel(t *testing.T) Model {
	t.Helper()
	dir := t.TempDir()
	sshDir := filepath.Join(dir, ".ssh")
	vaultDir := filepath.Join(dir, ".keyward")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgBytes := []byte("Host x\n    HostName example.com\n    User git\n")
	if err := os.WriteFile(filepath.Join(sshDir, "config"), cfgBytes, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.ParseBytes("config", cfgBytes)
	report := audit.Run(keyFixture(), &cfg, sshDir)

	m := New(keyFixture(), &cfg, report, sshDir, vaultDir)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m = next.(Model)
	m.active = ScreenKeys // simulate an unlocked vault landing on the key list
	return m
}

// writeKeyPair writes <name>.pub with a valid authorized_keys line and, when
// private is non-nil, <name> with exactly those bytes. Passing junk bytes yields
// the "private file present but unparseable" state that keys.Parse represents
// with an empty PrivateKeyPath and a set UnparsedPrivatePath.
func writeKeyPair(t *testing.T, dir, name string, private []byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".pub"), ssh.MarshalAuthorizedKey(sshPub), 0600); err != nil {
		t.Fatal(err)
	}
	if private != nil {
		if err := os.WriteFile(filepath.Join(dir, name), private, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func loadConfig(t *testing.T) (*config.Config, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	body := "Host *\n    StrictHostKeyChecking no\n\nHost myserver\n    HostName 10.0.0.1\n    User admin\n"
	if err := fsutil.WriteAtomic(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return &c, dir
}

var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

// stripANSI removes SGR escape sequences so columns can be counted.
func stripANSI(s string) string { return ansiRE.ReplaceAllString(s, "") }
