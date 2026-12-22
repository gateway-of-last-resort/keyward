package ui

// Headless TUI tests drive the Bubble Tea sub-models' update/view methods
// directly with synthesised key messages and assert on the resulting state;
// no terminal is involved.

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/crypto/ssh"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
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

// Messages never fade in tests: a test that needs one gone sends
// clearStatusMsg itself.
func init() { statusTimer = func(int) tea.Cmd { return nil } }

// applyCmd runs cmd (one level of a batch) and feeds each resulting message back
// into m. Commands those updates return are dropped.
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

// sendRoot feeds a key into the root Model and applies what it asks of the
// root itself (switching tabs, opening and closing layers, questions,
// messages), but not the commands that read the disk, so a test model built
// in memory keeps its data.
func sendRoot(t *testing.T, m Model, key string) (Model, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(k(key))
	return applyUI(next.(Model), cmd), nil
}

// applyUI runs cmd and feeds back the root's own messages, recursively;
// anything else (a reload, a background save) is dropped.
func applyUI(m Model, cmd tea.Cmd) Model {
	if cmd == nil {
		return m
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, c := range batch {
			m = applyUI(m, c)
		}
		return m
	}
	if seq, ok := sequence(msg); ok {
		for _, c := range seq {
			m = applyUI(m, c)
		}
		return m
	}
	switch msg.(type) {
	case navigateMsg, pushMsg, popMsg, openKeyMsg, confirmMsg, statusMsg, errMsg:
		next, c := m.Update(msg)
		return applyUI(next.(Model), c)
	}
	return m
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
	cfg := config.ParseBytes(filepath.Join(sshDir, "config"), cfgBytes)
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

// settle runs cmd the way the program would, feeding every message it yields
// back into m, until nothing is busy and nothing has arrived for a short while.
// Commands that sleep longer (the status fade, spinner ticks once nothing is
// busy) are left behind, so a test sees the state the user would see right after
// the action.
func settle(t *testing.T, m Model, cmd tea.Cmd) Model {
	t.Helper()
	msgs := make(chan tea.Msg, 64)
	start := func(c tea.Cmd) {
		if c == nil {
			return
		}
		go func() { msgs <- c() }()
	}
	if m.spinner.Spinner.FPS == 0 { // a zero spinner ticks without a pause
		m.spinner = newSpinner()
	}
	start(cmd)
	for steps := 0; steps < 500; steps++ {
		var msg tea.Msg
		select {
		case msg = <-msgs:
		case <-time.After(150 * time.Millisecond):
			if m.busy != "" {
				continue
			}
			return m
		}
		switch v := msg.(type) {
		case nil, tea.QuitMsg:
			continue
		case tea.BatchMsg:
			for _, c := range v {
				start(c)
			}
			continue
		}
		if seq, ok := sequence(msg); ok {
			go func() {
				for _, c := range seq {
					if c != nil {
						msgs <- c()
					}
				}
			}()
			continue
		}
		next, c := m.Update(msg)
		m = next.(Model)
		start(c)
	}
	t.Fatal("settle: too many messages")
	return m
}

// sequence unpacks the message tea.Sequence produces, whose type is not
// exported: a slice of commands to run one after another.
func sequence(msg tea.Msg) ([]tea.Cmd, bool) {
	v := reflect.ValueOf(msg)
	if v.Kind() != reflect.Slice || v.Type().Elem() != reflect.TypeOf(tea.Cmd(nil)) {
		return nil, false
	}
	out := make([]tea.Cmd, v.Len())
	for i := range out {
		out[i] = v.Index(i).Interface().(tea.Cmd)
	}
	return out, true
}

// press sends keys to the root model one at a time and settles after each.
func press(t *testing.T, m Model, keys ...string) Model {
	t.Helper()
	for _, key := range keys {
		next, cmd := m.Update(k(key))
		m = settle(t, next.(Model), cmd)
	}
	return m
}

// topIs returns the screen on top of the active tab as a T, failing the test
// when it is something else.
func topIs[T screen](t *testing.T, m Model) T {
	t.Helper()
	s, ok := m.top().(T)
	if !ok {
		t.Fatalf("top screen is %T", m.top())
	}
	return s
}

// hintsOf is the hint line bindings make when nothing has to give way.
func hintsOf(bs []key.Binding) string { return kit.Hints(bs, nil, 1000) }

// An operation slower than settle's quiet time, a busy disk for one, is waited
// for, in a model built without the root's spinner too.
func TestSettle_WaitsForASlowOperation(t *testing.T) {
	m := Model{active: ScreenKeys, width: 100, height: 30}
	done := false
	m = settle(t, m, runBusy("working", func() tea.Msg {
		time.Sleep(400 * time.Millisecond)
		done = true
		return nil
	}))
	if m.busy != "" || !done {
		t.Fatalf("settle returned while the operation was running (busy %q)", m.busy)
	}
}
