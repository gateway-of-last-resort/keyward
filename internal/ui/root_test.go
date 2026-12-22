package ui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

func TestNav_TabCyclesForward(t *testing.T) {
	m := Model{active: ScreenKeys}
	want := []Screen{ScreenAudit, ScreenConfig, ScreenKnownHosts, ScreenBackup, ScreenSettings, ScreenKeys}
	for i, w := range want {
		m, _ = sendRoot(t, m, "tab")
		if m.active != w {
			t.Fatalf("tab #%d: active = %v, want %v", i+1, m.active, w)
		}
	}
}

func TestNav_ShiftTabCyclesBackward(t *testing.T) {
	m := Model{active: ScreenKeys}
	m, _ = sendRoot(t, m, "shift+tab")
	if m.active != ScreenSettings {
		t.Fatalf("shift+tab from Keys: active = %v, want Settings", m.active)
	}
}

// TestFullProgram_RendersEveryScreen tabs through the whole program end to end and
// asserts each screen both becomes active in the expected order and renders a
// non-empty view without panicking: the full-program complement to the isolated
// sub-model tests. Colour is not asserted (lipgloss strips it under `go test`).
func TestFullProgram_RendersEveryScreen(t *testing.T) {
	m := fullModel(t)

	for i, want := range tabScreens {
		if i > 0 {
			m, _ = sendRoot(t, m, "tab")
		}
		if m.active != want {
			t.Fatalf("after %d tabs: active = %v, want %v", i, m.active, want)
		}
		if strings.TrimSpace(m.View()) == "" {
			t.Errorf("screen %v rendered an empty view", want)
		}
	}
}

// TestFullProgram_DrillIntoDetailAndBack drives the Keys -> Detail -> Keys action
// path through the root model, verifying the sub-screen navigation and that the
// detail view renders.
func TestFullProgram_DrillIntoDetailAndBack(t *testing.T) {
	m := fullModel(t)

	m, _ = sendRoot(t, m, "enter")
	topIs[keyDetailModel](t, m)
	if strings.TrimSpace(m.View()) == "" {
		t.Error("detail screen rendered an empty view")
	}
	// The details belong to the Keys tab: another tab and back keeps them.
	m, _ = sendRoot(t, m, "tab")
	m, _ = sendRoot(t, m, "shift+tab")
	topIs[keyDetailModel](t, m)

	m, _ = sendRoot(t, m, "esc")
	if m.active != ScreenKeys || len(m.layers[ScreenKeys]) != 0 {
		t.Fatalf("esc from the details should close them, active = %v", m.active)
	}
	m, _ = sendRoot(t, m, "esc")
	if m.active != ScreenKeys {
		t.Fatal("esc on a tab goes nowhere")
	}
}

func TestNav_QQuitsFromKeys(t *testing.T) {
	m := Model{active: ScreenKeys}
	_, cmd := m.Update(k("q"))
	if _, ok := runCmd(cmd).(tea.QuitMsg); !ok {
		t.Fatalf("q on keys screen should quit; got %T", runCmd(cmd))
	}
}

func TestQuit_AsksAboutUnsavedConfig(t *testing.T) {
	send := func(m Model, key string) (Model, tea.Cmd) {
		next, cmd := m.Update(k(key))
		return next.(Model), cmd
	}
	quits := func(cmd tea.Cmd) bool {
		_, ok := runCmd(cmd).(tea.QuitMsg)
		return ok
	}

	for _, first := range []string{"q", "ctrl+c"} {
		t.Run(first, func(t *testing.T) {
			m := fullModel(t)
			m.cfg.Modified = true
			m, cmd := send(m, first)
			if quits(cmd) || !strings.Contains(m.View(), "unsaved changes") {
				t.Fatalf("%s with unsaved config edits should ask first:\n%s", first, m.View())
			}
			m, cmd = send(m, "j")
			if quits(cmd) || !strings.Contains(m.View(), "unsaved changes") {
				t.Fatalf("a key other than y or n leaves the question open:\n%s", m.View())
			}
			m, cmd = send(m, "n")
			if quits(cmd) || strings.Contains(m.View(), "unsaved changes") {
				t.Fatalf("n withdraws the question:\n%s", m.View())
			}
			m, _ = send(m, first)
			if _, cmd = send(m, "y"); !quits(cmd) {
				t.Fatal("y quits")
			}
			if _, cmd = send(m, "ctrl+c"); !quits(cmd) {
				t.Fatal("ctrl+c while the question is open quits")
			}
		})
	}

	m := fullModel(t)
	if _, cmd := send(m, "q"); !quits(cmd) {
		t.Fatal("q without unsaved edits should quit at once")
	}
}

// §4.8: q while searching types the letter instead of quitting.
func TestNav_QDoesNotQuitWhileSearching(t *testing.T) {
	m := Model{active: ScreenKeys}
	m.keyList = newKeyListModel([]keys.Key{keyNamed("id_a")}, nil, "")
	m, _ = sendRoot(t, m, "/")
	next, cmd := m.Update(k("q"))
	m = next.(Model)
	if _, ok := runCmd(cmd).(tea.QuitMsg); ok {
		t.Fatal("q while searching must not quit")
	}
	if line := stripANSI(m.keyList.inputLine(80)); !strings.Contains(line, "q") {
		t.Fatalf("q while searching should be typed; field = %q", line)
	}
}

// An error stays until the user leaves the tab: key presses on the same screen
// keep it, so it can be read; a timed message goes when its timer fires.
func TestStatus_ErrorStaysUntilTabChange(t *testing.T) {
	m := Model{active: ScreenKeys, keys: keyFixture(), width: 100, height: 30}
	m.keyList = newKeyListModel(m.keys, nil, "")
	m = m.propagateSize()

	next, _ := m.Update(errMsg{errors.New("rotation failed")})
	m = next.(Model)
	for _, key := range []string{"down", "up", "j"} {
		next, _ = m.Update(k(key))
		m = next.(Model)
	}
	if m.status.text != "rotation failed" {
		t.Fatalf("error gone after key presses on the same tab: %+v", m.status)
	}
	next, _ = m.Update(clearStatusMsg{token: m.statusToken})
	if next.(Model).status.text == "" {
		t.Fatal("an error must not fade on a timer")
	}
	m, _ = m.navigate(navigateMsg{to: ScreenAudit})
	if m.status.text != "" {
		t.Fatalf("error survived the tab change: %+v", m.status)
	}

	m, _ = m.setStatus(statusSuccess, "saved")
	m, _ = m.navigate(navigateMsg{to: ScreenKeys})
	if m.status.text != "saved" {
		t.Fatal("a timed message runs out on its own; a tab change must not cut it short")
	}
	next, _ = m.Update(clearStatusMsg{token: m.statusToken - 1})
	if next.(Model).status.text == "" {
		t.Fatal("a stale timer tick cleared a newer message")
	}
	next, _ = m.Update(clearStatusMsg{token: m.statusToken})
	if next.(Model).status.text != "" {
		t.Fatal("the success message should go when its timer fires")
	}
}

// The message area sits above the hints with a blank row before it, takes its
// height from the body (the frame keeps its size), and wraps a long message to
// at most maxStatusLines, cutting the middle so the end still shows.
func TestStatus_MessageAreaLayout(t *testing.T) {
	m := Model{active: ScreenKeys, keys: keyFixture(), width: 80, height: 30}
	m.keyList = newKeyListModel(m.keys, nil, "")
	m = m.propagateSize()
	before := lipgloss.Height(m.View())
	bodyBefore := m.keyList.height

	m, _ = m.setStatus(statusError, strings.Repeat("very long failure text ", 30))
	view := m.View()
	if got := lipgloss.Height(view); got != before {
		t.Fatalf("frame height changed from %d to %d with a message", before, got)
	}
	lines := m.messageLines()
	if len(lines) != maxStatusLines || !strings.Contains(strings.Join(lines, ""), "…") ||
		!strings.HasSuffix(stripANSI(lines[len(lines)-1]), "failure text") {
		t.Fatalf("long message not capped at %d lines, cut in the middle with its end kept: %q", maxStatusLines, lines)
	}
	if got, want := m.keyList.height, bodyBefore-maxStatusLines-1; got != want {
		t.Errorf("body height with a %d-line message = %d, want %d", maxStatusLines, got, want)
	}
	rows := strings.Split(view, "\n")
	for i, r := range rows {
		if strings.Contains(r, "✗  very long") {
			if strings.Trim(rows[i-1], "│ ") != "" {
				t.Errorf("no blank row above the message: %q", rows[i-1])
			}
			if !strings.Contains(rows[i+maxStatusLines+1], "move") {
				t.Errorf("hints are not right below the message: %q", rows[i+maxStatusLines+1])
			}
			return
		}
	}
	t.Fatal("message not found in the view")
}

// Confirmations live in the message area too, not in the screen body. The
// question carries no key list: the hints right below show the answer keys.
func TestStatus_ConfirmationInMessageArea(t *testing.T) {
	cfg, dir := loadConfig(t)
	m := Model{active: ScreenConfig, cfg: cfg, sshDir: dir, width: 100, height: 30}
	m.cfgEditor = newConfigModel(cfg, dir, t.TempDir())
	m = m.propagateSize()
	m, _ = sendRoot(t, m, "d")

	if area := strings.Join(m.messageLines(), "\n"); !strings.Contains(area, "⚠  delete host *?") || strings.Contains(area, "press") {
		t.Fatalf("delete prompt in the message area = %q, want just the question", area)
	}
	if hints := strings.Join(m.hintsBar(), " "); !strings.Contains(hints, "y delete") {
		t.Errorf("hints do not show the answer keys: %q", hints)
	}
	if strings.Contains(m.cfgEditor.view(), "delete host") {
		t.Error("delete prompt still rendered inside the config screen")
	}
	m, _ = sendRoot(t, m, "esc")
	if m.messageLines() != nil || len(m.cfg.Blocks) != len(cfg.Blocks) {
		t.Error("cancelling the delete should clear the prompt and keep the host")
	}
}

// A joined error (errors.Join puts each part on its own line) reads as one
// sentence, and both the message and the hints keep a column off the frame.
func TestStatus_JoinedErrorAndGutter(t *testing.T) {
	m := Model{active: ScreenKeys, width: 100, height: 30}
	next, _ := m.Update(errMsg{errors.Join(errors.New("key rotation failed"), errors.New("failed to create key file"))})
	m = next.(Model)
	if want := "key rotation failed: failed to create key file"; m.status.text != want {
		t.Errorf("status text = %q, want %q", m.status.text, want)
	}
	if lines := m.messageLines(); len(lines) != 1 || !strings.HasPrefix(lines[0], " ✗  ") {
		t.Errorf("message area = %q, want one line starting with a gutter column", lines)
	}
	if hints := m.hintsBar()[1]; !strings.HasPrefix(hints, " ") {
		t.Errorf("hints touch the frame: %q", hints)
	}
}

// A later success of the same kind of action replaces the error it left.
func TestStatus_SuccessReplacesError(t *testing.T) {
	m := Model{active: ScreenKeys, width: 100, height: 30}
	next, _ := m.Update(errMsg{errors.New("could not add key to agent")})
	m = next.(Model)
	next, _ = m.Update(agentAddedMsg{})
	m = next.(Model)
	if m.status.level != statusSuccess || m.status.text != "added to ssh-agent" {
		t.Fatalf("status after a successful retry = %+v", m.status)
	}
}

// When a reload scan fails, the model must keep the existing keys and surface
// the error rather than blanking the list.
func TestModel_KeysReloadedErrorKeepsList(t *testing.T) {
	existing := []keys.Key{{PrivateKeyPath: "/ssh/id_ed25519", Algorithm: "ssh-ed25519"}}
	m := Model{active: ScreenKeys, keys: existing, sshDir: "/ssh"}

	next, _ := m.Update(keysReloadedMsg{sshDir: "/bad", err: os.ErrNotExist})
	m = next.(Model)

	if len(m.keys) != 1 || m.keys[0].PrivateKeyPath != "/ssh/id_ed25519" {
		t.Fatalf("keys were altered on reload error: %#v", m.keys)
	}
	if m.status.level != statusError || m.status.text == "" {
		t.Fatalf("expected an error message on reload error; got %+v", m.status)
	}
	if m.sshDir != "/ssh" {
		t.Fatalf("sshDir must not change on reload error; got %q", m.sshDir)
	}
}

// fitRight keeps the head of a string and appends "…" only when it overflows.

// stubScreen is a layer with a fixed summary, for header tests.
type stubScreen struct{ keyListModel }

var stubSummary string

func (stubScreen) summary() string { return stubSummary }

// The header shows a summary exactly when it fits the room summaryRoom
// reports, so a screen can pick a form that fits; at 80 columns that is 10.
func TestHeader_SummaryRoom(t *testing.T) {
	m := Model{active: ScreenKeys, width: 80, height: 24}
	m.layers = map[Screen][]screen{ScreenKeys: {stubScreen{}}}
	w, _ := m.bodySize()
	room := summaryRoom(w)
	if room != 10 {
		t.Errorf("summaryRoom at 80 columns = %d, want 10", room)
	}
	for _, n := range []int{room, room + 1} {
		stubSummary = strings.Repeat("x", n)
		line := m.header()[0]
		if shown := strings.Contains(line, stubSummary); shown != (n <= room) {
			t.Errorf("summary of %d cells shown = %v, room %d", n, shown, room)
		}
		if lipgloss.Width(line) > w {
			t.Errorf("header is %d cells in a %d-cell body", lipgloss.Width(line), w)
		}
	}
	stubSummary = ""
}

// Another tab opening a key ("enter" on an audit finding) lands on SSH Keys
// with that key's details alone, not stacked on details already open there.
func TestOpenKey_ReplacesKeysLayers(t *testing.T) {
	ks := keyFixture()
	m := Model{active: ScreenKeys, keys: ks, width: 100, height: 30}
	m = m.push(ScreenKeys, newKeyDetailModel(ks[0], nil, nil))
	m, _ = m.navigate(navigateMsg{to: ScreenAudit})
	m = applyUI(m, openKey(ks[1]))
	if m.active != ScreenKeys || len(m.layers[ScreenKeys]) != 1 {
		t.Fatalf("active = %v, %d layers on SSH Keys, want the one details layer", m.active, len(m.layers[ScreenKeys]))
	}
	if d := topIs[keyDetailModel](t, m); d.key.IdentityPath() != ks[1].IdentityPath() {
		t.Errorf("details show %s, want %s", d.key.IdentityPath(), ks[1].IdentityPath())
	}
}

func TestSaveConfigThen(t *testing.T) {
	marker := func() (tea.Cmd, *atomic.Bool) {
		ran := new(atomic.Bool)
		return func() tea.Msg { ran.Store(true); return nil }, ran
	}
	path := func(m Model) string { return filepath.Join(m.sshDir, "config") }

	t.Run("nothing to save runs then at once", func(t *testing.T) {
		m := fullModel(t)
		then, ran := marker()
		m = settle(t, m, saveConfigThen(then))
		if !ran.Load() || strings.Contains(m.View(), "config saved") {
			t.Fatalf("then ran = %v, view:\n%s", ran.Load(), m.View())
		}
	})

	t.Run("saves, then runs then", func(t *testing.T) {
		m := fullModel(t)
		m.cfg.Modified = true
		then, ran := marker()
		m = settle(t, m, saveConfigThen(then))
		if !ran.Load() || m.cfg == nil || m.cfg.Modified || !strings.Contains(m.View(), "config saved") {
			t.Fatalf("then ran = %v, cfg = %+v, view:\n%s", ran.Load(), m.cfg, m.View())
		}
	})

	for _, answer := range []string{"n", "y"} {
		t.Run("changed on disk, "+answer, func(t *testing.T) {
			m := fullModel(t)
			m.cfg.Modified = true
			outside := []byte("Host outside\n    User other\n")
			if err := os.WriteFile(path(m), outside, 0600); err != nil {
				t.Fatal(err)
			}
			then, ran := marker()
			m = settle(t, m, saveConfigThen(then))
			if ran.Load() || !strings.Contains(m.View(), "changed on disk") {
				t.Fatalf("a file changed on disk asks before anything runs:\n%s", m.View())
			}
			m = press(t, m, answer)
			got, err := os.ReadFile(path(m))
			if err != nil {
				t.Fatal(err)
			}
			if !ran.Load() {
				t.Fatalf("%s goes on with what waited for the save", answer)
			}
			if kept := string(got) == string(outside); kept != (answer == "n") {
				t.Fatalf("%s: file on disk now %q", answer, got)
			}
		})
	}
}

func TestRestore_DropsConfigEdits(t *testing.T) {
	m := fullModel(t)
	m.cfg.Modified = true
	before := m.cfg
	m = settle(t, m, func() tea.Msg { return backupResultMsg{msg: "restored", restored: true} })
	if m.cfg == nil || m.cfg == before || m.cfg.Modified {
		t.Fatalf("after a restore the editor shows the restored file, cfg = %+v", m.cfg)
	}
	if _, cmd := m.Update(k("q")); cmd == nil {
		t.Fatal("q quits without asking about edits the restore replaced")
	} else if _, ok := runCmd(cmd).(tea.QuitMsg); !ok {
		t.Fatal("q quits without asking about edits the restore replaced")
	}
}

// A config that exists but cannot be read reaches the screens as cfgErr, so
// Config can say so instead of offering to create one.
func TestReload_CarriesTheConfigReadError(t *testing.T) {
	m := fullModel(t)
	path := filepath.Join(m.sshDir, "config")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	m = settle(t, m, m.reloadKeys())
	if d := m.data(); d.cfg != nil || d.cfgErr == nil {
		t.Fatalf("after a reload with a directory in place of the config: cfg %v, cfgErr %v", d.cfg, d.cfgErr)
	}
}

func TestQuestion_OverBusyAndTooSmall(t *testing.T) {
	update := func(m Model, msg tea.Msg) (Model, tea.Cmd) {
		next, cmd := m.Update(msg)
		return next.(Model), cmd
	}
	quits := func(cmd tea.Cmd) bool {
		_, ok := runCmd(cmd).(tea.QuitMsg)
		return cmd != nil && ok
	}
	busy := func(m Model) Model {
		m, _ = update(m, busyMsg{label: "restoring", token: 1})
		return m
	}
	small := func(m Model) Model {
		m, _ = update(m, tea.WindowSizeMsg{Width: 60, Height: 20})
		return m
	}

	t.Run("q on the too-small screen does nothing over unsaved config", func(t *testing.T) {
		m := fullModel(t)
		m.cfg.Modified = true
		m, cmd := update(small(m), k("q"))
		if quits(cmd) || m.confirm != nil || !strings.Contains(m.View(), "make the window larger to go on") {
			t.Fatalf("q must neither quit nor ask an unseen question:\n%s", m.View())
		}
	})
	t.Run("a question waits unseen behind the too-small screen", func(t *testing.T) {
		m := applyUI(fullModel(t), askConfirm("delete id_x? This cannot be undone", "delete", tea.Quit))
		m = small(m)
		if v := m.View(); strings.Contains(v, "delete id_x") || !strings.Contains(v, "answer the question") {
			t.Fatalf("the question must wait behind the notice:\n%s", v)
		}
		for _, key := range []string{"y", "n", "esc", "q"} {
			if next, cmd := update(m, k(key)); cmd != nil || next.confirm == nil {
				t.Fatalf("%s acted on a question that is not on screen", key)
			}
		}
		m, _ = update(m, tea.WindowSizeMsg{Width: 80, Height: 24})
		if !strings.Contains(m.View(), "delete id_x") {
			t.Fatalf("the question must come back with the window:\n%s", m.View())
		}
		if _, cmd := update(m, k("y")); !quits(cmd) {
			t.Fatal("y answers it once it is on screen")
		}
	})
	t.Run("q on the too-small screen does nothing during an operation", func(t *testing.T) {
		m := small(busy(fullModel(t)))
		if _, cmd := update(m, k("q")); quits(cmd) {
			t.Fatal("only ctrl+c works while an operation runs")
		}
	})
	t.Run("ctrl+c during an operation shows its question", func(t *testing.T) {
		m := busy(fullModel(t))
		m.cfg.Modified = true
		m, cmd := update(m, k("ctrl+c"))
		if quits(cmd) || !strings.Contains(m.View(), "unsaved changes") {
			t.Fatalf("the quit question must replace the spinner:\n%s", m.View())
		}
		if hints := stripANSI(strings.Join(m.hintsBar(), "\n")); !strings.Contains(hints, "y quit") || strings.Contains(hints, "working") {
			t.Fatalf("the hints must answer the question, not the operation: %q", hints)
		}
		if _, cmd = update(m, k("y")); !quits(cmd) {
			t.Fatal("y quits even while the operation runs")
		}
	})
}

// A question too long for the message area loses its middle, not the end
// that says what is at stake.
func TestQuestion_KeepsItsEnd(t *testing.T) {
	m := fullModel(t)
	m, _ = func() (Model, tea.Cmd) {
		next, cmd := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
		return next.(Model), cmd
	}()
	long := strings.Repeat("very_long_directory_name/", 12)
	m = applyUI(m, askConfirm("delete id_ed25519 from ~/"+long+"? This cannot be undone", "delete", nil))
	if v := stripANSI(m.View()); !strings.Contains(v, "cannot be undone") || !strings.Contains(v, "delete id_ed25519") {
		t.Fatalf("the question's start and end must both show:\n%s", v)
	}
}

// In a question whose n does something (askChoice), esc cancels both answers.
func TestAskChoice_EscCancels(t *testing.T) {
	ran := map[string]bool{}
	mark := func(name string) tea.Cmd {
		return func() tea.Msg { ran[name] = true; return nil }
	}
	for _, key := range []string{"y", "n", "esc"} {
		t.Run(key, func(t *testing.T) {
			clear(ran)
			m := applyUI(fullModel(t), askChoice("save first?", "save first", mark("yes"), "back up without", mark("no")))
			if hints := stripANSI(strings.Join(m.hintsBar(), "\n")); !strings.Contains(hints, "esc cancel") || !strings.Contains(hints, "n back up without") {
				t.Fatalf("hints = %q", hints)
			}
			next, cmd := m.Update(k(key))
			runCmd(cmd)
			if next.(Model).confirm != nil {
				t.Fatal("any answer closes the question")
			}
			want := map[string]bool{"y": ran["yes"] && !ran["no"], "n": ran["no"] && !ran["yes"], "esc": !ran["yes"] && !ran["no"]}
			if !want[key] {
				t.Fatalf("%s ran %v", key, ran)
			}
		})
	}
}

// The movement keys every tab has are listed once, under Everywhere.
func TestHelp_MovementKeysAreEverywhere(t *testing.T) {
	m := fullModel(t)
	view := stripANSI(strings.Join(m.helpView(), "\n"))
	split := strings.Index(view, "Everywhere")
	if split < 0 {
		t.Fatalf("no Everywhere section:\n%s", view)
	}
	screen, everywhere := view[:split], view[split:]
	for _, k := range []string{"↑/↓", "g/G", "pgup/pgdn"} {
		if strings.Contains(screen, k) || !strings.Contains(everywhere, k) {
			t.Errorf("%s belongs under Everywhere only:\n%s", k, view)
		}
	}
}

// Copying with no way to copy is one notice from the root, whichever tab
// asked, and it does not stick like an error.
func TestCopy_NoClipboardIsANotice(t *testing.T) {
	m := fullModel(t)
	m.clip = app.Clipboard{}
	next, _ := m.Update(copyMsg{text: "x", what: "path"})
	m = next.(Model)
	if m.status.level != statusNotice || m.status.text != app.ErrNoClipboard.Error() {
		t.Fatalf("status = %+v, want the no-clipboard notice", m.status)
	}
}

// Deleting a key asks, then runs as a busy operation like every other
// change on disk.
func TestDeleteKey_RunsBusy(t *testing.T) {
	m := fullModel(t)
	m = applyUI(m, askDeleteKey(m.keys[0]))
	if m.confirm == nil {
		t.Fatal("delete asks first")
	}
	_, cmd := m.Update(k("y"))
	if seq, ok := sequence(runCmd(cmd)); !ok || len(seq) != 2 {
		t.Fatalf("y runs a busy sequence, got %T", runCmd(cmd))
	} else if _, ok := runCmd(seq[0]).(busyMsg); !ok {
		t.Fatal("the operation starts by showing the spinner")
	}
}

// TestFilter_NotOnAnEmptyList pins '/' to the lists the hint offers it on:
// with nothing listed there is nothing to filter.
func TestFilter_NotOnAnEmptyList(t *testing.T) {
	tests := []struct {
		name   string
		screen screen
	}{
		{"keys", keyTab(keyData(), 80, 20)},
		{"audit", newAuditModel(audit.AuditReport{}).setSize(80, 20)},
		{"known hosts", knownHostsModel{width: 80, height: 20}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := tt.screen.handle(k("/"))
			if s.capturing() {
				t.Error("/ opened a filter over an empty list")
			}
			if strings.Contains(hintsOf(s.bindings()), "/ filter") {
				t.Error("the hints offer a filter over an empty list")
			}
		})
	}
}

// A terminal that measures rune by rune must get no cluster whose width depends
// on it, and the classic Windows console no cluster of several runes at all:
// either moves its cursor further than the layout counted and the rows wrap.
func TestFrame_ClustersEveryTerminalDraws(t *testing.T) {
	w := edgeNewWorld(t, "")
	w.key(t, "x_cafe\u0301", "\u2764\ufe0f \U0001F44D\U0001F3FD")
	w.key(t, "x_\U0001F468\u200d\U0001F469\u200d\U0001F467", "\U0001F1E9\U0001F1EA")
	for _, size := range [][2]int{{80, 24}, {140, 40}} {
		m := w.open(t, size[0], size[1], nil)
		frame := m.View()
		if strings.Contains(frame, "\u200d") || kit.PortableClusters(frame) != frame {
			t.Errorf("%dx%d: the frame holds clusters whose width depends on the terminal", size[0], size[1])
		}
		if kit.ConsoleSafe(frame) == frame {
			t.Fatalf("%dx%d: nothing in the frame for the console to rewrite", size[0], size[1])
		}
		frame = m.OnConsoleHost().View()
		if kit.ConsoleSafe(frame) != frame {
			t.Errorf("%dx%d: the console frame still holds what the console cannot draw", size[0], size[1])
		}
		for i, l := range strings.Split(frame, "\n") {
			if got := ansi.StringWidth(l); got != size[0] {
				t.Errorf("%dx%d line %d is %d cells: %q", size[0], size[1], i, got, stripANSI(l))
			}
		}
	}
}
