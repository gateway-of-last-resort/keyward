package ui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

func TestNav_TabCyclesForward(t *testing.T) {
	m := Model{active: ScreenKeys}
	want := []Screen{ScreenAudit, ScreenConfig, ScreenGenerate, ScreenKnownHosts, ScreenBackup, ScreenSettings, ScreenKeys}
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
	if m.active != ScreenDetail {
		t.Fatalf("enter on a key should open Detail, active = %v", m.active)
	}
	if strings.TrimSpace(m.View()) == "" {
		t.Error("detail screen rendered an empty view")
	}

	m, _ = sendRoot(t, m, "esc")
	if m.active != ScreenKeys {
		t.Fatalf("esc from Detail should return to Keys, active = %v", m.active)
	}
}

// TestSaveStore_SnapshotsBeforeSave proves the background save marshals a snapshot:
// mutating the live store after saveStore() is called must not change what lands
// on disk, so a concurrent metadata edit cannot race the Save's map read.
func TestSaveStore_SnapshotsBeforeSave(t *testing.T) {
	dir := t.TempDir()
	vaultDir := filepath.Join(dir, ".keyward")
	if err := storage.Init(vaultDir); err != nil {
		t.Fatal(err)
	}
	id, err := crypto.InitMasterKey(filepath.Join(vaultDir, "master.key"), "pw")
	if err != nil {
		t.Fatal(err)
	}

	st := storage.Store{Keys: map[string]storage.KeyMetadata{}}
	if err := storage.Put(&st, storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "snapshot"}); err != nil {
		t.Fatal(err)
	}
	m := Model{store: &st, identity: id, vaultDir: vaultDir}

	cmd := m.saveStore()
	// Mutate the live store after the snapshot is taken but before the save runs.
	delete(st.Keys, "SHA256:x")
	st.Keys["SHA256:y"] = storage.KeyMetadata{Fingerprint: "SHA256:y"}

	runCmd(cmd)

	loaded, err := storage.Load(vaultDir, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Get(loaded, "SHA256:x"); err != nil {
		t.Error("snapshot should have saved the pre-mutation entry SHA256:x")
	}
	if _, err := storage.Get(loaded, "SHA256:y"); err == nil {
		t.Error("post-snapshot mutation SHA256:y must not appear in the saved store")
	}
}

// Background saves run on separate goroutines, so a newer snapshot can reach the
// disk before an older one. The older save must then be dropped instead of
// overwriting the newer metadata.
func TestSaveStore_StaleSnapshotDropped(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), ".keyward")
	if err := storage.Init(vaultDir); err != nil {
		t.Fatal(err)
	}
	id, err := crypto.InitMasterKey(filepath.Join(vaultDir, "master.key"), "pw")
	if err != nil {
		t.Fatal(err)
	}

	st := storage.Store{Keys: map[string]storage.KeyMetadata{}}
	m := Model{store: &st, identity: id, vaultDir: vaultDir, saver: &storeSaver{}}

	st.Keys["SHA256:x"] = storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "old"}
	older := m.saveStore()
	st.Keys["SHA256:x"] = storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "new"}
	newer := m.saveStore()

	runCmd(newer)
	runCmd(older)

	loaded, err := storage.Load(vaultDir, id)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Keys["SHA256:x"].Note; got != "new" {
		t.Fatalf("note on disk = %q, want the newer snapshot %q", got, "new")
	}
}

func TestNav_QQuitsFromKeys(t *testing.T) {
	m := Model{active: ScreenKeys}
	next, cmd := m.Update(k("q"))
	_, cmd = next.Update(runCmd(cmd))
	if _, ok := runCmd(cmd).(tea.QuitMsg); !ok {
		t.Fatalf("q on keys screen should quit; got %T", runCmd(cmd))
	}
}

func TestQuit_AsksAboutUnsavedConfig(t *testing.T) {
	press := func(m Model, key string) (Model, tea.Cmd) {
		next, cmd := m.Update(k(key))
		if msg, ok := runCmd(cmd).(quitMsg); ok {
			next, cmd = next.(Model).Update(msg)
		}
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
			m, cmd := press(m, first)
			if quits(cmd) || !strings.Contains(m.View(), "unsaved changes") {
				t.Fatalf("%s with unsaved config edits should ask first:\n%s", first, m.View())
			}
			m, cmd = press(m, "j")
			if quits(cmd) || strings.Contains(m.View(), "unsaved changes") {
				t.Fatalf("any other key should cancel the question:\n%s", m.View())
			}
			m, _ = press(m, first)
			if _, cmd = press(m, first); !quits(cmd) {
				t.Fatalf("a second %s should quit", first)
			}
		})
	}

	m := fullModel(t)
	if _, cmd := press(m, "q"); !quits(cmd) {
		t.Fatal("q without unsaved edits should quit at once")
	}
}

// §4.8: q while searching types the letter instead of quitting.
func TestNav_QDoesNotQuitWhileSearching(t *testing.T) {
	m := Model{active: ScreenKeys}
	m.keyList = newKeyListModel(nil, nil, "")
	m.keyList.searching = true
	next, cmd := m.Update(k("q"))
	m = next.(Model)
	if _, ok := runCmd(cmd).(tea.QuitMsg); ok {
		t.Fatal("q while searching must not quit")
	}
	if m.keyList.query != "q" {
		t.Fatalf("q while searching should be typed; query = %q", m.keyList.query)
	}
}

func TestScrollOffset(t *testing.T) {
	tests := []struct {
		name                        string
		offset, cursor, rows, total int
		want                        int
	}{
		{"fits on screen", 0, 3, 10, 5, 0},
		{"inside the window", 4, 8, 10, 30, 4},
		{"past the bottom edge", 4, 14, 10, 30, 5},
		{"above the top edge", 6, 3, 10, 30, 3},
		{"list shrank under the window", 20, 4, 10, 12, 2},
		{"zero rows treated as one", 0, 7, 0, 30, 7},
	}
	for _, tt := range tests {
		if got := scrollOffset(tt.offset, tt.cursor, tt.rows, tt.total); got != tt.want {
			t.Errorf("%s: scrollOffset(%d, %d, %d, %d) = %d, want %d",
				tt.name, tt.offset, tt.cursor, tt.rows, tt.total, got, tt.want)
		}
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
// at most maxStatusLines with an ellipsis.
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
	if len(lines) != maxStatusLines || !strings.HasSuffix(lines[len(lines)-1], "…") {
		t.Fatalf("long message not capped at %d lines with an ellipsis: %q", maxStatusLines, lines)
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
			if !strings.Contains(rows[i+maxStatusLines+1], "navigate") {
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
	m, _ = m.navigate(navigateMsg{to: ScreenConfig})
	next, _ := m.Update(k("d"))
	m = next.(Model)

	if area := strings.Join(m.messageLines(), "\n"); !strings.Contains(area, "⚠  delete host *?") || strings.Contains(area, "press") {
		t.Fatalf("delete prompt in the message area = %q, want just the question", area)
	}
	if hints := m.statusBar(); !strings.Contains(hints, "d  confirm delete host") {
		t.Errorf("hints do not show the answer keys: %q", hints)
	}
	if strings.Contains(m.cfgEditor.view(), "delete host?") {
		t.Error("delete prompt still rendered inside the config screen")
	}
	next, _ = m.Update(k("esc"))
	if next.(Model).messageLines() != nil {
		t.Error("cancelling the delete should clear the prompt")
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
	if hints := strings.Split(m.statusBar(), "\n")[1]; !strings.HasPrefix(hints, " ") {
		t.Errorf("hints touch the frame: %q", hints)
	}
}

// A later success of the same kind of action replaces the error it left.
func TestStatus_SuccessReplacesError(t *testing.T) {
	m := Model{active: ScreenDetail, width: 100, height: 30}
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
func TestFitRight(t *testing.T) {
	cases := []struct {
		name string
		s    string
		n    int
		want string
	}{
		{"fits exactly", "82.70.50.109", 12, "82.70.50.109"},
		{"shorter than n", "60", 12, "60"},
		{"truncated", "/Users/weiqur/.ssh/some-really-long-identity-file", 12, "/Users/weiq…"},
		{"n too small returns input", "value", 1, "value"},
		{"empty", "", 12, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := fitRight(tc.s, tc.n)
			if got != tc.want {
				t.Fatalf("fitRight(%q, %d) = %q, want %q", tc.s, tc.n, got, tc.want)
			}
			if tc.n > 1 && len([]rune(got)) > tc.n {
				t.Fatalf("result %q exceeds width %d", got, tc.n)
			}
		})
	}
}
