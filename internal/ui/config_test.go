package ui

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// sized gives an editor built in a test the size of a body.
func sized(m configModel, w, h int) configModel { return m.setSize(w, h).(configModel) }

// Regression: saving the config triggers a re-scan, and handling the result
// rebuilds both the config editor and the key list from scratch. That drops
// their width/height, and the Hosts/Parameters panes clamp their row windows to
// a single line, so right after a save the editor showed one host and one
// param until the user switched tabs (navigate happens to call propagateSize).
func TestConfig_ReloadKeepsPaneSize(t *testing.T) {
	cfg := config.ParseBytes("/home/u/.ssh/config", []byte("Host a\n    User a\n\nHost b\n    User b\n"))
	m := Model{active: ScreenConfig, width: 100, height: 40, cfg: &cfg}
	m.cfgEditor = newConfigModel(m.cfg, "/home/u/.ssh", t.TempDir())
	m.keyList = newKeyListModel(nil, nil, "")
	m = m.propagateSize()

	baseline := m.cfgEditor.height
	if baseline <= 1 {
		t.Fatalf("baseline editor height = %d, want > 1", baseline)
	}

	next, _ := m.Update(keysReloadedMsg{sshDir: "/home/u/.ssh", snap: app.Snapshot{Config: &cfg}})
	m = next.(Model)

	if m.cfgEditor.height != baseline {
		t.Fatalf("editor height after reload = %d, want %d", m.cfgEditor.height, baseline)
	}
	if m.keyList.height != baseline {
		t.Fatalf("key list height after reload = %d, want %d", m.keyList.height, baseline)
	}
}

// Regression: a CRLF config wiped rows off the screen. Comment rows render the
// token's Raw line (so a commented-out param shows exactly as written), and on
// a CRLF file that Raw ends in '\r'. Printing it reset the cursor to column 0
// and overwrote whatever was already on that row, including the host name in
// the neighbouring pane, since the two panes are joined line by line. Reported
// on Windows 26.07: the first host's name vanished and the divider jumped.
func TestConfig_CRLFCommentDoesNotCorruptRender(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	body := "# header comment\r\n\r\nHost insecure\r\n    User root\r\n#    Port 22\r\n\r\nHost fine\r\n    User deploy\r\n"
	if err := fsutil.WriteAtomic(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}

	m := sized(newConfigModel(&cfg, dir, t.TempDir()), 100, 30)

	out := m.view()
	if strings.ContainsRune(out, '\r') {
		t.Error("rendered view contains a carriage return; it will corrupt the terminal")
	}
	// The name of the block that owns the header comment must survive.
	if !strings.Contains(out, "insecure") {
		t.Error("host name missing from the rendered view")
	}

	// Same check with the cursor parked on the comment row in the params pane,
	// which takes the other of the two Raw-rendering branches.
	m, _ = m.update(k("enter"))
	m, _ = m.update(k("down"))
	if out := m.view(); strings.ContainsRune(out, '\r') {
		t.Error("selected comment row emits a carriage return")
	}

	// The file itself must be untouched: Raw is sanitized for display only.
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != body {
		t.Error("rendering must not rewrite the config file")
	}
}

// A parameter's key and value are free text off disk like host patterns and
// comment rows, so the editor must strip control characters from them too.
func TestConfig_StripControlCharsFromParams(t *testing.T) {
	c := config.ParseBytes("/ssh/config", []byte(
		"Host a\n    User "+hostileText+"\n    Bad"+hostileText+" value\n"))

	m := sized(newConfigModel(&c, "/ssh", t.TempDir()), 160, 20)
	assertNoControlBytes(t, "hosts pane focused", m.view())

	m, _ = m.update(k("enter"))
	for range 2 {
		assertNoControlBytes(t, "params pane focused", m.view())
		assertNoControlBytes(t, "summary", m.summary())
		m, _ = m.update(k("down"))
	}
	if !strings.Contains(m.view(), "evil]52;c;cm0gLXJmIH4=2J") {
		t.Error("the printable part of the value should still be shown")
	}

	if got := string(config.Serialize(&c)); !strings.Contains(got, hostileText) {
		t.Error("display sanitizing must not change what is written back")
	}
}

// s asks before saving, so a stray s changes nothing; y saves through the
// root, which reports it and rescans, and the editor keeps its selection.
func TestConfig_SaveAsksFirst(t *testing.T) {
	m := press(t, fullModel(t), "3", "a", "web", "enter")
	path := m.cfg.Path
	before, _ := os.ReadFile(path)

	m = press(t, m, "s")
	if m.confirm == nil || m.confirm.question != "save "+kit.DisplayPath(path)+"?" {
		t.Fatalf("s should ask first, question = %+v", m.confirm)
	}
	m = press(t, m, "n")
	if got, _ := os.ReadFile(path); string(got) != string(before) || !m.cfg.Modified {
		t.Fatalf("n wrote the file or dropped the edit: %q, modified %v", got, m.cfg.Modified)
	}

	m, _ = m.setStatus(statusError, "config not saved: earlier problem")
	m = press(t, m, "s", "y")
	if m.status.level != statusSuccess || m.status.text != "config saved" {
		t.Errorf("message after the save = %+v, want success \"config saved\"", m.status)
	}
	if m.busy != "" {
		t.Errorf("still busy after the save: %q", m.busy)
	}
	if got, _ := os.ReadFile(path); !strings.Contains(string(got), "Host web") {
		t.Errorf("file after the save: %q", got)
	}
	if m.cfgEditor.cfg.Modified || m.cfgEditor.block != 1 || m.cfgEditor.cfg.Blocks[1].Pattern != "web" {
		t.Errorf("after the rescan: modified %v, selected %d, want web (1) saved",
			m.cfgEditor.cfg.Modified, m.cfgEditor.block)
	}
	if history, _ := filepath.Glob(filepath.Join(m.vaultDir, "backups", "config", "config_*.bak")); len(history) != 1 {
		t.Errorf("history copies in the vault = %v, want one", history)
	}
}

// s with nothing changed writes nothing, asks nothing and says so.
func TestConfig_SaveWithNothingToSave(t *testing.T) {
	m := press(t, fullModel(t), "3")
	before, _ := os.Stat(m.cfg.Path)
	next, cmd := m.Update(k("s"))
	m = applyCmd(next.(Model), cmd)
	if m.confirm != nil || m.status.level != statusNotice || m.status.text != "nothing to save" {
		t.Errorf("question %+v, message %+v, want only the nothing to save notice", m.confirm, m.status)
	}
	if after, _ := os.Stat(m.cfg.Path); !after.ModTime().Equal(before.ModTime()) {
		t.Error("the file was written")
	}
}

func TestConfig_AddHost(t *testing.T) { // §8.4
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	before := len(cfg.Blocks)
	m, _ = m.update(k("a")) // add host
	m, _ = m.update(k("staging"))
	m, _ = m.update(k("enter"))
	if len(m.cfg.Blocks) != before+1 {
		t.Fatalf("blocks = %d, want %d", len(m.cfg.Blocks), before+1)
	}
	if !m.cfg.Modified {
		t.Fatal("config should be marked modified")
	}
	if m.cfg.Blocks[len(m.cfg.Blocks)-1].Pattern != "staging" || m.block != before {
		t.Fatalf("new block pattern = %q, selected %d", m.cfg.Blocks[len(m.cfg.Blocks)-1].Pattern, m.block)
	}
}

// Deleting a block must remove the one under the cursor even when another block
// carries the same pattern; deletion used to look the block up by pattern and
// remove the first match. The question tells the two apart.
func TestConfig_DeleteDuplicatePatternBlock(t *testing.T) {
	cfg := config.ParseBytes("cfg", []byte("Host *\n    User top\n\nHost *\n    User bottom\n"))
	m := newConfigModel(&cfg, t.TempDir(), t.TempDir())
	m, _ = m.update(k("down"))
	m, cmd := m.update(k("d"))
	if len(m.cfg.Blocks) != 2 {
		t.Fatal("d must ask before deleting")
	}
	ask := runCmd(cmd).(confirmMsg)
	if ask.question != "delete host * (User bottom)?" {
		t.Errorf("question = %q, want it to name the block", ask.question)
	}
	m, _ = m.update(runCmd(ask.onYes))
	if len(m.cfg.Blocks) != 1 {
		t.Fatalf("blocks = %d, want 1", len(m.cfg.Blocks))
	}
	if v, _ := config.GetParam(&m.cfg.Blocks[0], "User"); len(v) != 1 || v[0] != "top" {
		t.Fatalf("remaining block User = %v, want [top]", v)
	}
}

// The new-parameter form: enter goes from the key to the value to the button,
// and enter on the button adds the line after the block's last parameter.
func TestConfig_AddParam(t *testing.T) { // §8.6
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	m, _ = m.update(k("enter")) // focus right pane (block 0)
	m, _ = m.update(k("a"))     // add param
	if !m.adding || !m.capturing() {
		t.Fatal("a in the Parameters pane should open the form and take the keys")
	}
	for _, key := range []string{"Port", "enter", "2222", "enter", "enter"} {
		m, _ = m.update(k(key))
	}
	if m.adding {
		t.Fatal("still in add-param mode after the button")
	}
	if !m.cfg.Modified {
		t.Fatal("config should be modified after add param")
	}
	if v, ok := config.GetParam(&m.cfg.Blocks[0], "Port"); !ok || v[0] != "2222" {
		t.Fatalf("Port 2222 not added to block: %v", v)
	}
	if tok := paramTokens(m.cfg.Blocks[0])[m.params.Cursor()]; tok.Key != "Port" {
		t.Errorf("cursor on %q, want the new parameter", tok.Key)
	}
}

// A keyword missing from the dictionary is added as written, with a warning
// under the field: OpenSSH gains keywords faster than the dictionary does.
func TestConfig_AddParamUnknownKeyword(t *testing.T) { // §8.7
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	for _, key := range []string{"enter", "a", "Foobar", "enter"} {
		m, _ = m.update(k(key))
	}
	if got := m.form.Error("key"); !strings.Contains(got, "Foobar") {
		t.Fatalf("warning under the key = %q, want one naming the keyword", got)
	}
	if m.form.Focused() != "value" {
		t.Fatalf("focus on %q, want the value: the keyword is accepted", m.form.Focused())
	}

	for _, key := range []string{"baz", "enter", "enter"} {
		m, _ = m.update(k(key))
	}
	if vals, ok := config.GetParam(&m.cfg.Blocks[0], "Foobar"); !ok || vals[0] != "baz" {
		t.Fatalf("Foobar baz not added; got %v", vals)
	}
}

// Host and Match open blocks; added as a parameter they would split the block
// they were added to once the file is written and read back. A bad value is
// refused under its own field.
func TestConfig_AddParamErrorsUnderTheField(t *testing.T) {
	for _, key := range []string{"Host", "match", "two words"} {
		cfg, dir := loadConfig(t)
		m := newConfigModel(cfg, dir, t.TempDir())
		for _, kk := range []string{"enter", "a", key, "enter"} {
			m, _ = m.update(k(kk))
		}
		if m.form.Error("key") == "" || m.form.Focused() != "key" {
			t.Errorf("%s accepted as a parameter key", key)
		}
	}

	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	for _, kk := range []string{"enter", "a", "Port", "enter", "99999", "enter", "enter"} {
		m, _ = m.update(k(kk))
	}
	if got := m.form.Error("value"); !strings.Contains(got, "between 1 and 65535") || m.form.Focused() != "value" {
		t.Errorf("error under the value = %q, focus %q", got, m.form.Focused())
	}
	if _, ok := config.GetParam(&m.cfg.Blocks[0], "Port"); ok {
		t.Error("an invalid value was added")
	}
	m, _ = m.update(k("esc"))
	if m.adding || m.cfg.Modified {
		t.Errorf("esc should close the form without a change (adding %v, modified %v)", m.adding, m.cfg.Modified)
	}
}

func TestConfig_PortValidation(t *testing.T) { // §8.8
	for _, tc := range []struct{ val, want string }{
		{"abc", "must be a number"},
		{"99999", "between 1 and 65535"},
	} {
		if err := config.ValidateParamValue("Port", tc.val); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("Port=%q: got %v, want substring %q", tc.val, err, tc.want)
		}
	}
	if err := config.ValidateParamValue("Port", "2222"); err != nil {
		t.Fatalf("Port=2222 should be valid; got %v", err)
	}
}

// §8.9: ForwardAgent takes yes, no, a socket path or a $VARIABLE; AddKeysToAgent
// takes yes, no, ask, confirm or a lifetime.
func TestConfig_ForwardAgentAccepts(t *testing.T) {
	for _, v := range []string{"yes", "no", "$SSH_AUTH_SOCK", "~/.ssh/agent.sock"} {
		if err := config.ValidateParamValue("ForwardAgent", v); err != nil {
			t.Fatalf("ForwardAgent=%q should be valid; got %v", v, err)
		}
	}
	for _, v := range []string{"yes", "ask", "confirm", "1h", "confirm 30m"} {
		if err := config.ValidateParamValue("AddKeysToAgent", v); err != nil {
			t.Fatalf("AddKeysToAgent=%q should be valid; got %v", v, err)
		}
	}
	if err := config.ValidateParamValue("AddKeysToAgent", "maybe"); err == nil {
		t.Fatal("AddKeysToAgent=maybe should be rejected")
	}
	if err := config.ValidateParamValue("ForwardAgent", "maybe"); err == nil {
		t.Fatal("ForwardAgent=maybe should be rejected")
	}
}

func TestConfig_ToggleComment(t *testing.T) { // §8.11
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	m, _ = m.update(k("enter")) // right pane, block 0 (Host *) has 1 param
	m, _ = m.update(k("t"))     // toggle comment
	if !m.cfg.Modified {
		t.Fatal("toggle should mark config modified")
	}
	blk := m.cfg.Blocks[0]
	if blk.Tokens[paramTokenIdx(&blk, 0)].Type != config.COMMENT {
		t.Fatal("param should be commented out after toggle")
	}
	m, _ = m.update(k("t")) // toggle back
	blk = m.cfg.Blocks[0]
	if blk.Tokens[paramTokenIdx(&blk, 0)].Type != config.PARAM {
		t.Fatal("param should be uncommented after second toggle")
	}
}

// With no config, a creates an empty one through an operation, and the new
// config survives switching tabs: the root keeps it, so the editor gets it
// back on every visit.
func TestConfig_CreateWhenMissing(t *testing.T) { // §8.16
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	m := Model{active: ScreenConfig, sshDir: sshDir, vaultDir: filepath.Join(home, ".keyward"),
		width: 100, height: 30, spinner: newSpinner()}
	m = m.refreshAll().propagateSize()
	if v := m.cfgEditor.view(); !strings.Contains(v, "no config at") || !strings.Contains(v, "press a to create it") {
		t.Errorf("no-config view = %q", v)
	}
	if got := hintsOf(m.cfgEditor.bindings()); got != "a create config" {
		t.Errorf("hints = %q", got)
	}

	m = press(t, m, "a")
	if m.cfgEditor.cfg == nil || m.cfg == nil {
		t.Fatal("a should create an empty config")
	}
	if _, err := config.ParseFile(filepath.Join(sshDir, "config")); err != nil {
		t.Fatalf("config file not created: %v", err)
	}
	if m.status.level != statusSuccess || !strings.Contains(m.status.text, "created") {
		t.Errorf("message = %+v", m.status)
	}

	m = press(t, m, "a", "staging", "enter", "tab", "shift+tab")
	if m.cfgEditor.cfg == nil {
		t.Fatal("editor lost the created config after a tab switch")
	}
	if len(m.cfgEditor.cfg.Blocks) != 1 || m.cfgEditor.cfg.Blocks[0].Pattern != "staging" {
		t.Fatalf("unsaved block lost after a tab switch: %+v", m.cfgEditor.cfg.Blocks)
	}
}

// Every line stays inside the body however long a value, a pattern or what is
// typed; fields scroll instead of widening their row, and the divider between
// the panes never moves.
func TestConfig_LongValueNeverOverflows(t *testing.T) {
	cfg, dir := loadConfig(t)
	long := strings.Repeat("very-long-proxy-command-", 8) // ~192 chars
	cfg.Blocks[1].Tokens[2].Value = long                  // myserver → HostName
	m := sized(newConfigModel(cfg, dir, t.TempDir()), 100, 20)

	steps := [][]string{
		{"down", "enter"}, // the long value, cut
		{"e", "x"},        // typing at its end scrolls
		{"esc", "a", "ProxyCommand", "tab", long}, // the form scrolls too
		{"esc", "esc", "r", long},                 // rename scrolls in the Hosts pane
		{"enter"},                                 // a long name is cut
		{"a", long},                               // so is a new one
		{"esc", "C"},                              // and the copy's
	}
	for _, keys := range steps {
		for _, key := range keys {
			m, _ = m.update(k(key))
		}
		hostsPaneOverflow(t, m, keys)
	}
	if !strings.Contains(m.view(), "…") {
		t.Error("long text should be cut with an ellipsis")
	}
}

// hostsPaneOverflow asserts no view line spills past the body or past the
// Hosts pane into the divider column.
func hostsPaneOverflow(t *testing.T, m configModel, after []string) {
	t.Helper()
	leftW, _ := m.paneWidths()
	for _, line := range strings.Split(m.view(), "\n") {
		if w := lipgloss.Width(line); w > m.width {
			t.Fatalf("after %q a line overflows: width %d > %d\n%q", after, w, m.width, line)
		}
		plain := []rune(stripANSI(line))
		if strings.ContainsRune(string(plain), '│') && len(plain) > leftW &&
			!strings.HasPrefix(strings.TrimLeft(string(plain[leftW:]), " "), "│") {
			t.Fatalf("after %q the divider moved from column %d:\n%q", after, leftW+1, string(plain))
		}
	}
}

// writeConfig replaces the config of a fullModel's SSH directory and has the
// root read it again, as after a change made outside keyward.
func writeConfig(t *testing.T, m Model, body string) Model {
	t.Helper()
	if err := os.WriteFile(filepath.Join(m.sshDir, "config"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return settle(t, m, m.reloadKeys())
}

// A config that is there but cannot be read is reported as such; a is not
// offered and does not write an empty config over it.
func TestConfig_UnreadableConfigIsNotReplaced(t *testing.T) {
	t.Run("a directory in its place", func(t *testing.T) {
		m := fullModel(t)
		path := filepath.Join(m.sshDir, "config")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		m = press(t, settle(t, m, m.reloadKeys()), "3")
		if v := stripANSI(m.cfgEditor.view()); !strings.Contains(v, "cannot read") || !strings.Contains(v, "is a directory") ||
			strings.Contains(v, "create") {
			t.Errorf("view = %q, want the read error and no offer to create", v)
		}
		if hints := hintsOf(m.cfgEditor.bindings()); strings.Contains(hints, "create") {
			t.Errorf("hints offer to create: %q", hints)
		}
		m = press(t, m, "a")
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			t.Errorf("a replaced the directory: %v, %v", info, err)
		}
	})

	t.Run("no permission to read it", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("file modes cannot make a file unreadable here")
		}
		m := fullModel(t)
		path := filepath.Join(m.sshDir, "config")
		want, _ := os.ReadFile(path)
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
		m = press(t, settle(t, m, m.reloadKeys()), "3", "a")
		if v := stripANSI(m.cfgEditor.view()); !strings.Contains(v, "permission denied") {
			t.Errorf("view = %q, want the read error", v)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); string(got) != string(want) {
			t.Errorf("config is now %q, want %q", got, want)
		}
	})
}

// A config written by someone else after keyward looked is not replaced by
// a: the screen says so and reads it.
func TestConfig_CreateKeepsAFileThatAppeared(t *testing.T) {
	m := fullModel(t)
	path := filepath.Join(m.sshDir, "config")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	m = press(t, settle(t, m, m.reloadKeys()), "3")
	if m.cfg != nil {
		t.Fatal("setup: the config should be gone")
	}
	const theirs = "Host theirs\n    User them\n"
	if err := os.WriteFile(path, []byte(theirs), 0o600); err != nil {
		t.Fatal(err)
	}
	m = press(t, m, "a")
	if got, _ := os.ReadFile(path); string(got) != theirs {
		t.Errorf("config is now %q", got)
	}
	if m.status.level != statusNotice || !strings.Contains(m.status.text, "appeared") {
		t.Errorf("message = %+v", m.status)
	}
	if m.cfgEditor.cfg == nil || patterns(m.cfgEditor.cfg) != "theirs" {
		t.Error("the editor should show the config that appeared")
	}
}

// A rescan keeps the selected host by what it is, not by its place: a block
// added above it from outside does not move the selection to another host.
func TestConfig_ReloadKeepsTheSelection(t *testing.T) {
	const body = "Host a\n    User 1\n\nHost work\n    HostName 10.0.0.5\n\nHost work\n    HostName 10.0.0.6\n\nHost z\n    User 2\n"
	m := press(t, writeConfig(t, fullModel(t), body), "3", "down", "down", "enter", "down")
	if blockHint(&m.cfgEditor.cfg.Blocks[m.cfgEditor.block]) != "10.0.0.6" {
		t.Fatal("setup: the second Host work should be selected")
	}
	m = writeConfig(t, m, "Host work\n    HostName 10.9.9.9\n\nHost new\n    User 3\n\n"+body)
	m = press(t, m, "tab", "shift+tab")
	sel := &m.cfgEditor.cfg.Blocks[m.cfgEditor.block]
	if sel.Pattern != "work" || blockHint(sel) != "10.0.0.6" {
		t.Errorf("selected %s (%s) after the rescan, want the same Host work", sel.Pattern, blockHint(sel))
	}
	if !m.cfgEditor.paneRight || m.cfgEditor.params.Cursor() != 0 {
		t.Errorf("the Parameters pane should keep its focus and line: %v %d", m.cfgEditor.paneRight, m.cfgEditor.params.Cursor())
	}

	m = writeConfig(t, m, "Host only\n")
	if m.cfgEditor.block != 0 || m.cfgEditor.cfg.Blocks[0].Pattern != "only" {
		t.Errorf("a selection that is gone should fall back inside the list: %d", m.cfgEditor.block)
	}
}
