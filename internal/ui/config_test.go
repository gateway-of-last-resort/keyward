package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
)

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

	next, _ := m.Update(keysReloadedMsg{sshDir: "/home/u/.ssh", cfg: &cfg})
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

	m := newConfigModel(&cfg, dir, t.TempDir())
	m.width, m.height = 100, 30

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
	m.paneRight = true
	m.paramCursor = 1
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

// A successful save reports success through the message area, replacing any
// earlier failure shown there.
func TestConfig_SaveReportsSuccess(t *testing.T) {
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	m, _ = m.update(k("a")) // add a host so the config is modified
	m, _ = m.update(k("staging"))
	m, _ = m.update(k("enter"))
	if !m.cfg.Modified {
		t.Fatal("expected modified config")
	}

	root := Model{active: ScreenConfig, cfg: cfg, sshDir: dir, cfgEditor: m, width: 100, height: 30}
	root, _ = root.setStatus(statusError, "save failed: earlier problem")
	_, cmd := m.update(k("s"))
	root = applyCmd(root, cmd)
	if root.status.level != statusSuccess || root.status.text != "saved" {
		t.Fatalf("status after a successful save = %+v, want success \"saved\"", root.status)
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
	if m.cfg.Blocks[len(m.cfg.Blocks)-1].Pattern != "staging" {
		t.Fatalf("new block pattern = %q", m.cfg.Blocks[len(m.cfg.Blocks)-1].Pattern)
	}
}

// Deleting a block must remove the one under the cursor even when another block
// carries the same pattern; deletion used to look the block up by pattern and
// remove the first match.
func TestConfig_DeleteDuplicatePatternBlock(t *testing.T) {
	cfg := config.ParseBytes("cfg", []byte("Host *\n    User top\n\nHost *\n    User bottom\n"))
	m := newConfigModel(&cfg, t.TempDir(), t.TempDir())
	m, _ = m.update(k("down"))
	m, _ = m.update(k("d"))
	m, _ = m.update(k("d"))
	if len(m.cfg.Blocks) != 1 {
		t.Fatalf("blocks = %d, want 1", len(m.cfg.Blocks))
	}
	if v, _ := config.GetParam(&m.cfg.Blocks[0], "User"); len(v) != 1 || v[0] != "top" {
		t.Fatalf("remaining block User = %v, want [top]", v)
	}
}

func TestConfig_AddParam(t *testing.T) { // §8.6
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	m, _ = m.update(k("enter")) // focus right pane (block 0)
	m, _ = m.update(k("a"))     // add param
	m, _ = m.update(k("Port"))
	m, _ = m.update(k("enter")) // key -> value
	m, _ = m.update(k("2222"))
	m, _ = m.update(k("enter")) // confirm
	if m.addingParam {
		t.Fatal("still in add-param mode after confirm")
	}
	if !m.cfg.Modified {
		t.Fatal("config should be modified after add param")
	}
	found := false
	for _, tok := range m.cfg.Blocks[0].Tokens {
		if tok.Type == config.PARAM && tok.Key == "Port" && tok.Value == "2222" {
			found = true
		}
	}
	if !found {
		t.Fatal("Port 2222 not added to block")
	}
}

// A keyword missing from the dictionary is added as written, with a notice:
// OpenSSH gains keywords faster than the dictionary does.
func TestConfig_AddParamUnknownKeyword(t *testing.T) { // §8.7
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	m, _ = m.update(k("enter"))
	m, _ = m.update(k("a"))
	m, _ = m.update(k("Foobar"))
	m, cmd := m.update(k("enter"))
	if m.addParamErr != "" {
		t.Fatalf("unknown keyword was rejected: %q", m.addParamErr)
	}
	if cmd == nil {
		t.Fatal("expected a notice about the unknown keyword")
	}
	if msg, ok := cmd().(statusMsg); !ok || msg.level != statusNotice || !strings.Contains(msg.text, "Foobar") {
		t.Fatalf("notice = %#v, want a statusNotice naming the keyword", cmd())
	}

	m, _ = m.update(k("baz"))
	m, _ = m.update(k("enter"))
	if vals, ok := config.GetParam(&m.cfg.Blocks[0], "Foobar"); !ok || vals[0] != "baz" {
		t.Fatalf("Foobar baz not added; got %v", vals)
	}
}

// Host and Match open blocks; added as a parameter they would split the block
// they were added to once the file is written and read back.
func TestConfig_AddParamRejectsBlockKeywords(t *testing.T) {
	for _, key := range []string{"Host", "match"} {
		cfg, dir := loadConfig(t)
		m := newConfigModel(cfg, dir, t.TempDir())
		m, _ = m.update(k("enter")) // open the first block's parameters
		m, _ = m.update(k("a"))
		m, _ = m.update(k(key))
		m, _ = m.update(k("enter"))
		if m.addParamErr == "" {
			t.Errorf("%s accepted as a parameter key", key)
		}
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

func TestConfig_CreateEmptyWhenMissing(t *testing.T) { // §8.16
	dir := t.TempDir()
	m := newConfigModel(nil, dir, t.TempDir())
	m, _ = m.update(k("n"))
	if m.cfg == nil {
		t.Fatal("'n' should create an empty config")
	}
	if _, err := config.ParseFile(filepath.Join(dir, "config")); err != nil {
		t.Fatalf("config file not created: %v", err)
	}
}

// A config created with 'n' must survive switching tabs: the editor is rebuilt
// from the root model's cfg on every visit, and the root used to keep nil.
func TestConfig_CreatedConfigSurvivesTabSwitch(t *testing.T) {
	dir := t.TempDir()
	m := Model{active: ScreenConfig, sshDir: dir, width: 100, height: 30}
	m, _ = m.navigate(navigateMsg{to: ScreenConfig})

	next, cmd := m.Update(k("n"))
	m = applyCmd(next.(Model), cmd)

	m.cfgEditor, _ = m.cfgEditor.update(k("a"))
	m.cfgEditor, _ = m.cfgEditor.update(k("staging"))
	m.cfgEditor, _ = m.cfgEditor.update(k("enter"))

	m, _ = m.navigate(navigateMsg{to: ScreenKeys})
	m, _ = m.navigate(navigateMsg{to: ScreenConfig})

	if m.cfgEditor.cfg == nil {
		t.Fatal("editor lost the created config after a tab switch")
	}
	if len(m.cfgEditor.cfg.Blocks) != 1 || m.cfgEditor.cfg.Blocks[0].Pattern != "staging" {
		t.Fatalf("unsaved block lost after a tab switch: %+v", m.cfgEditor.cfg.Blocks)
	}
}

// Saving the config triggers a rescan. That rescan used to rebuild the editor,
// so the "saved" message vanished at once and the cursor jumped to the first
// host; the editor must keep both.
func TestConfig_SaveKeepsStatusAndCursor(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(sshDir, "config")
	if err := os.WriteFile(path, []byte("Host a\n    User x\n\nHost b\n    User y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	vaultDir := filepath.Join(home, ".keyward")
	m := Model{active: ScreenConfig, sshDir: sshDir, vaultDir: vaultDir, cfg: &c, width: 100, height: 30}
	m, _ = m.navigate(navigateMsg{to: ScreenConfig})

	m.cfgEditor, _ = m.cfgEditor.update(k("down")) // select host b
	m.cfgEditor, _ = m.cfgEditor.update(k("r"))
	m.cfgEditor.renameInput.SetValue("b2")
	m.cfgEditor, _ = m.cfgEditor.update(k("enter"))

	next, cmd := m.Update(k("s"))
	m = applyCmd(next.(Model), cmd) // the "saved" message and the rescan

	if m.status.text != "saved" {
		t.Errorf("message after the rescan = %q, want the saved message", m.status.text)
	}
	if m.cfgEditor.blockCursor != 1 {
		t.Errorf("blockCursor after the rescan = %d, want 1 (host b2)", m.cfgEditor.blockCursor)
	}
	if got := m.cfgEditor.cfg.Blocks[1].Pattern; got != "b2" {
		t.Errorf("editor shows %q, want the reloaded b2", got)
	}
	if history, _ := filepath.Glob(filepath.Join(vaultDir, "backups", "config", "config_*.bak")); len(history) != 1 {
		t.Errorf("history copies in the vault = %v, want one", history)
	}
}

// Editing an overlong value must scroll horizontally inside a fixed window;
// no rendered line may ever exceed the pane width and push the frame out.
func TestConfig_LongValueNeverOverflows(t *testing.T) {
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	m.width, m.height = 100, 20

	long := strings.Repeat("very-long-proxy-command-", 8) // ~192 chars
	m.cfg.Blocks[1].Tokens[2].Value = long                // myserver → HostName

	// Static view: the value is truncated with a trailing ellipsis.
	m, _ = m.update(k("down")) // select "myserver"
	m, _ = m.update(k("enter"))
	for _, line := range strings.Split(m.view(), "\n") {
		if w := lipgloss.Width(line); w > m.width {
			t.Fatalf("static view line overflows: width %d > %d\n%q", w, m.width, line)
		}
	}
	if !strings.Contains(m.view(), "…") {
		t.Fatal("static view should truncate the long value with an ellipsis")
	}

	// Edit mode: the input window is fixed; typing and cursor movement scroll
	// the value instead of widening the row.
	m, _ = m.update(k("e"))
	if !m.editing {
		t.Fatal("expected edit mode")
	}
	if m.editInput.Width <= 0 {
		t.Fatal("editInput.Width must be set on edit start for horizontal scrolling")
	}
	m, _ = m.update(k("x")) // type at the end
	for _, line := range strings.Split(m.view(), "\n") {
		if w := lipgloss.Width(line); w > m.width {
			t.Fatalf("edit view line overflows: width %d > %d\n%q", w, m.width, line)
		}
	}
	m, _ = m.update(k("esc"))

	// Add-param form: a long value typed into the inputs scrolls too.
	m, _ = m.update(k("a"))
	m, _ = m.update(k("ProxyCommand"))
	m, _ = m.update(k("tab"))
	m, _ = m.update(k(long))
	if m.addParamInputs[1].Width <= 0 {
		t.Fatal("add-param input width must be set for horizontal scrolling")
	}
	for _, line := range strings.Split(m.view(), "\n") {
		if w := lipgloss.Width(line); w > m.width {
			t.Fatalf("add-param view line overflows: width %d > %d\n%q", w, m.width, line)
		}
	}
	m, _ = m.update(k("esc"))

	// Hosts pane: renaming to / adding an overlong pattern scrolls inside the
	// pane and never pushes the divider; a long static name is truncated.
	m, _ = m.update(k("esc")) // back to left pane
	m, _ = m.update(k("r"))
	if m.renameInput.Width <= 0 {
		t.Fatal("rename input width must be set for horizontal scrolling")
	}
	m, _ = m.update(k(long))
	hostsPaneOverflow(t, m)
	m, _ = m.update(k("enter")) // commit rename → long static name
	hostsPaneOverflow(t, m)

	m, _ = m.update(k("a"))
	m, _ = m.update(k(long))
	hostsPaneOverflow(t, m)
}

// hostsPaneOverflow asserts no view line spills past the Hosts pane into the
// divider column.
func hostsPaneOverflow(t *testing.T, m configModel) {
	t.Helper()
	leftW, _ := m.paneWidths()
	for _, line := range strings.Split(m.view(), "\n") {
		if w := lipgloss.Width(line); w > m.width {
			t.Fatalf("view line overflows frame: width %d > %d\n%q", w, m.width, line)
		}
		// Every joined line must still carry the divider at column leftW+1.
		plain := []rune(stripANSI(line))
		if strings.ContainsRune(string(plain), '│') && len(plain) > leftW &&
			!strings.HasPrefix(strings.TrimLeft(string(plain[leftW:]), " "), "│") {
			t.Fatalf("divider shifted from column %d:\n%q", leftW+1, string(plain))
		}
	}
}
