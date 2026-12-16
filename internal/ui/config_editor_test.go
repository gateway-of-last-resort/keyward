package ui

import (
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

func editorFor(t *testing.T, raw string) configModel {
	t.Helper()
	c := config.ParseBytes("/ssh/config", []byte(raw))
	return sized(newConfigModel(&c, "/ssh", t.TempDir()), 118, 24)
}

func patterns(c *config.Config) string {
	var out []string
	for _, b := range c.Blocks {
		out = append(out, b.Pattern)
	}
	return strings.Join(out, ",")
}

// The validator's findings reach the screen: a count in the summary, a mark on
// the host and on the line, and the message under the line the cursor is on.
func TestConfig_ShowsValidatorFindings(t *testing.T) {
	m := editorFor(t, "Host ok\n    User a\n\nHost bad\n    User b\n    Port 99999\n")

	if sum := stripANSI(m.summary()); !strings.Contains(sum, "✗ 1") {
		t.Errorf("summary should count one error: %q", sum)
	}
	view := m.view()
	if strings.Count(view, "✗") != 1 {
		t.Errorf("one mark, on the host with the finding:\n%s", view)
	}
	if strings.Contains(view, "between 1 and 65535") {
		t.Error("the message belongs under the cursor line, not on every screen")
	}

	m, _ = m.update(k("down"))  // Host bad
	m, _ = m.update(k("enter")) // parameters pane
	m, _ = m.update(k("down"))  // Port
	view = m.view()
	if !strings.Contains(view, "Port must be between 1 and 65535") {
		t.Errorf("message missing under the flagged line:\n%s", view)
	}
	if strings.Contains(view, "!") {
		t.Errorf("the selected line carries the same mark as the others, not a !:\n%s", view)
	}

	// Fixing the value clears the finding at once.
	m, _ = m.update(k("e"))
	for range "99999" {
		m, _ = m.update(k("backspace"))
	}
	m, _ = m.update(k("2222"))
	m, _ = m.update(k("enter"))
	if view = m.view(); strings.Contains(view, "✗") || strings.Contains(m.summary(), "✗") {
		t.Errorf("finding should be gone after the fix:\n%s", view)
	}
}

func TestConfig_GlobalFindingHasItsOwnLine(t *testing.T) {
	m := editorFor(t, "StrictHostKeyChecking no\n\nHost a\n    User x\n")
	if view := m.view(); !strings.Contains(view, "before the first Host") {
		t.Errorf("a finding on a line outside every block must still be shown:\n%s", view)
	}
}

// An edited value is checked like an added one, and the error stays under
// the field until the value changes.
func TestConfig_EditValueErrorUnderTheField(t *testing.T) {
	m := editorFor(t, "Host a\n    Port 22\n")
	for _, key := range []string{"enter", "e", "backspace", "backspace", "x", "enter"} {
		m, _ = m.update(k(key))
	}
	if m.edit != editValue || !strings.Contains(m.editErr, "must be a number") {
		t.Fatalf("edit %v, error %q: want the field kept open with the error", m.edit, m.editErr)
	}
	if view := m.view(); !strings.Contains(view, "✗ Port must be a number") {
		t.Errorf("error not under the field:\n%s", view)
	}
	m, _ = m.update(k("backspace"))
	if m.editErr != "" {
		t.Errorf("error kept after the value changed: %q", m.editErr)
	}
	m, _ = m.update(k("esc"))
	if v, _ := config.GetParam(&m.cfg.Blocks[0], "Port"); v[0] != "22" || m.cfg.Modified {
		t.Errorf("esc should leave the value as it was: %v, modified %v", v, m.cfg.Modified)
	}
}

func TestConfig_HostFilter(t *testing.T) {
	m := editorFor(t, "Host web\n    HostName 10.0.0.1\n\nHost db\n    User postgres\n\nHost cache\n    User redis\n")

	m, _ = m.update(k("/"))
	if !m.capturing() {
		t.Fatal("typing a filter must hold the global keys")
	}
	m, _ = m.update(k("postgres"))
	if got := m.visibleBlocks(); len(got) != 1 || m.cfg.Blocks[got[0]].Pattern != "db" {
		t.Fatalf("filter by User: visible = %v", got)
	}
	if m.cfg.Blocks[m.block].Pattern != "db" {
		t.Errorf("cursor should move to the only match, is on %q", m.cfg.Blocks[m.block].Pattern)
	}
	view := m.view()
	if strings.Contains(view, "cache") || !strings.Contains(view, "db") {
		t.Errorf("only the match should be listed:\n%s", view)
	}

	m, _ = m.update(k("enter"))
	if m.filter.Typing() || m.filter.Query() != "postgres" {
		t.Fatalf("enter keeps the filter: typing=%v query=%q", m.filter.Typing(), m.filter.Query())
	}
	if !strings.Contains(hintsOf(m.bindings()), "esc clear filter") {
		t.Errorf("hints should say how to clear the filter: %q", hintsOf(m.bindings()))
	}
	m, _ = m.update(k("K"))
	if got := patterns(m.cfg); got != "web,db,cache" {
		t.Errorf("reordering under a filter must be refused, order is %s", got)
	}

	m, cmd := m.update(k("esc"))
	if m.filter.Query() != "" || cmd != nil {
		t.Errorf("first esc clears the filter without leaving the screen (filter=%q)", m.filter.Query())
	}

	m, _ = m.update(k("/"))
	m, _ = m.update(k("nomatch"))
	if m.hasBlock() {
		t.Error("no block is selected when nothing matches")
	}
	m, _ = m.update(k("enter"))
	if view := m.view(); !strings.Contains(view, "no host matches") {
		t.Errorf("an empty result should say so:\n%s", view)
	}
	m, _ = m.update(k("d"))
	if got := patterns(m.cfg); got != "web,db,cache" {
		t.Errorf("delete with nothing listed removed a block: %s", got)
	}
}

// esc closes the Parameters pane, then the filter, and at the top does nothing.
func TestConfig_EscLeavesOneLayerAtATime(t *testing.T) {
	m := editorFor(t, "Host web\n    User a\n\nHost db\n    User b\n")
	for _, key := range []string{"/", "web", "enter", "enter"} {
		m, _ = m.update(k(key))
	}
	if !m.paneRight || m.filter.Query() != "web" {
		t.Fatalf("setup: paneRight %v filter %q", m.paneRight, m.filter.Query())
	}
	m, _ = m.update(k("esc"))
	if m.paneRight || m.filter.Query() != "web" {
		t.Fatalf("first esc should only close the Parameters pane (filter %q)", m.filter.Query())
	}
	m, _ = m.update(k("esc"))
	if m.filter.Query() != "" {
		t.Fatal("second esc should clear the filter")
	}
	before := m
	m, cmd := m.update(k("esc"))
	if cmd != nil || m.block != before.block || m.paneRight {
		t.Error("esc at the top should do nothing")
	}
}

// The lists stop at their ends instead of wrapping around, and g/G jump there.
func TestConfig_ListsDoNotWrap(t *testing.T) {
	m := editorFor(t, "Host a\n    User 1\n    Port 22\n\nHost b\n    User 2\n\nHost c\n    User 3\n")
	m, _ = m.update(k("up"))
	if m.block != 0 {
		t.Errorf("up on the first host moved to %d", m.block)
	}
	m, _ = m.update(k("G"))
	m, _ = m.update(k("down"))
	if m.block != 2 {
		t.Errorf("down past the last host moved to %d", m.block)
	}
	m, _ = m.update(k("g"))
	m, _ = m.update(k("enter"))
	m, _ = m.update(k("up"))
	m, _ = m.update(k("down"))
	m, _ = m.update(k("down"))
	if m.params.Cursor() != 1 {
		t.Errorf("params cursor = %d, want 1 (the last line, no wrap)", m.params.Cursor())
	}
}

func TestConfig_DuplicateAndMoveHosts(t *testing.T) {
	m := editorFor(t, "Host a\n    User x\n\nHost b\n    User y\n\nHost *\n    User z\n")

	if m, _ := m.update(k("c")); m.edit != editNone {
		t.Fatal("c copies to the clipboard; it must not start a duplicate")
	}
	m, _ = m.update(k("C"))
	if got := m.input.Value(); got != "a-copy" {
		t.Fatalf("duplicate should propose a name, got %q", got)
	}
	if view := m.view(); strings.Index(view, "a-copy") > strings.Index(view, " b ") && strings.Contains(view, " b ") {
		t.Errorf("the copy's row should sit right after the original:\n%s", view)
	}
	m, _ = m.update(k("enter"))
	// Right after the original: after the final Host * its values would lose
	// to those set there.
	if got := patterns(m.cfg); got != "a,a-copy,b,*" {
		t.Fatalf("after copy: %s", got)
	}
	if vals, _ := config.GetParam(&m.cfg.Blocks[1], "User"); len(vals) != 1 || vals[0] != "x" {
		t.Errorf("the copy should carry the parameters, got %v", vals)
	}
	if m.block != 1 || !m.cfg.Modified {
		t.Errorf("block=%d modified=%v, want the copy selected and the config modified", m.block, m.cfg.Modified)
	}

	m, _ = m.update(k("K"))
	if got := patterns(m.cfg); got != "a-copy,a,b,*" || m.block != 0 {
		t.Fatalf("after a move up: %s, block %d", got, m.block)
	}
	m, _ = m.update(k("K"))
	if got := patterns(m.cfg); got != "a-copy,a,b,*" {
		t.Errorf("moving past the top changed the order: %s", got)
	}
	m, _ = m.update(k("J"))
	if got := patterns(m.cfg); got != "a,a-copy,b,*" || m.block != 1 {
		t.Errorf("after a move down: %s, block %d", got, m.block)
	}

	// The reordered file must still parse back into the same blocks.
	out := config.Serialize(m.cfg)
	back := config.ParseBytes("/ssh/config", out)
	if got := patterns(&back); got != "a,a-copy,b,*" {
		t.Errorf("round trip after reordering: %s\n%s", got, out)
	}
}

// A Match copy is offered with the same condition: "user git-copy" would be
// another condition. A copy that matches the filter keeps it; one that does
// not clears it, so the copy is not hidden.
func TestConfig_CopyKeepsMatchConditionAndFilter(t *testing.T) {
	m := editorFor(t, "Match user git\n    User x\n\nHost web\n    User y\n\nHost db\n    User z\n")

	m, _ = m.update(k("C"))
	if got := m.input.Value(); got != "user git" {
		t.Errorf("Match copy proposed %q, want the same condition", got)
	}
	m, _ = m.update(k("esc"))

	for _, key := range []string{"/", "web", "enter", "C", "enter"} {
		m, _ = m.update(k(key))
	}
	if m.filter.Query() != "web" || patterns(m.cfg) != "user git,web,web-copy,db" {
		t.Errorf("filter %q, blocks %s: want the filter kept and the copy after web", m.filter.Query(), patterns(m.cfg))
	}

	m, _ = m.update(k("C"))
	m.input.SetValue("api")
	m, _ = m.update(k("enter"))
	if m.filter.Query() != "" || !m.hasBlock() || m.cfg.Blocks[m.block].Pattern != "api" {
		t.Errorf("filter %q, selected %q: want the filter cleared and the copy selected", m.filter.Query(), m.cfg.Blocks[m.block].Pattern)
	}
}

// Two blocks with one pattern are told apart in the list by a hint after the
// name. Without it moving one past the other changed nothing on screen, so the
// reorder looked like it had not happened.
func TestConfig_SameNamedHostsShowWhatSetsThemApart(t *testing.T) {
	m := editorFor(t, "Host *\n    ServerAliveInterval 30\n\nHost web\n    HostName 10.0.0.5\n\nHost *\n    ForwardAgent no\n")

	view := m.view()
	first, second := strings.Index(view, "ServerAliveInterval 30"), strings.Index(view, "ForwardAgent no")
	if first < 0 || second < 0 || first > second {
		t.Fatalf("both Host * rows should carry a hint, in file order:\n%s", view)
	}
	if strings.Count(view, "10.0.0.5") != 0 {
		t.Errorf("a host with a unique pattern needs no hint:\n%s", view)
	}

	m, _ = m.update(k("J")) // past web
	m, _ = m.update(k("J")) // past the other Host *
	view = m.view()
	first, second = strings.Index(view, "ServerAliveInterval 30"), strings.Index(view, "ForwardAgent no")
	if first < second {
		t.Errorf("after the move the hints should have swapped rows:\n%s", view)
	}
	if got := patterns(m.cfg); got != "web,*,*" {
		t.Errorf("order = %s", got)
	}
}

func TestConfig_EditThatLeavesTheFilter(t *testing.T) {
	const raw = "Host web\n    HostName 10.0.0.1\n\nHost db\n\nHost cache\n    HostName 10.0.0.3\n"
	filtered := func(t *testing.T) configModel {
		m := editorFor(t, raw)
		for _, key := range []string{"/", "10.0.0.1", "enter"} {
			m, _ = m.update(k(key))
		}
		return m
	}

	t.Run("edit a value", func(t *testing.T) {
		m := filtered(t)
		m, _ = m.update(k("enter"))
		m, _ = m.update(k("e"))
		m.input.SetValue("9.9.9.9")
		m, cmd := m.update(k("enter"))
		if m.paneRight || m.hasBlock() {
			t.Fatalf("Parameters kept the focus on a hidden block (paneRight=%v)", m.paneRight)
		}
		if msg, ok := runCmd(cmd).(statusMsg); !ok || !strings.Contains(msg.text, "web no longer matches the filter") {
			t.Errorf("expected a notice, got %#v", runCmd(cmd))
		}
		for _, key := range []string{"e", "t", "d"} {
			m, _ = m.update(k(key))
		}
		if m.adding || m.edit == editValue || m.cfg.Blocks[0].Tokens[1].Value != "9.9.9.9" {
			t.Errorf("keys still acted on the hidden block: %q", m.cfg.Blocks[0].Tokens[1].Raw)
		}
	})

	t.Run("rename", func(t *testing.T) {
		m := editorFor(t, raw)
		for _, key := range []string{"/", "web", "enter", "r"} {
			m, _ = m.update(k(key))
		}
		m.input.SetValue("api")
		m, cmd := m.update(k("enter"))
		if m.hasBlock() {
			t.Error("the renamed block is hidden but still selected")
		}
		if msg, ok := runCmd(cmd).(statusMsg); !ok || !strings.Contains(msg.text, "api no longer matches the filter") {
			t.Errorf("expected a notice, got %#v", runCmd(cmd))
		}
	})

	t.Run("no notice when the filter itself matches nothing", func(t *testing.T) {
		m := editorFor(t, raw)
		for _, key := range []string{"/", "nomatch"} {
			m, _ = m.update(k(key))
		}
		if _, cmd := m.update(k("enter")); cmd != nil {
			if msg, ok := runCmd(cmd).(statusMsg); ok {
				t.Errorf("unexpected notice %q", msg.text)
			}
		}
	})
}

// c copies the selected host's block, or the selected value, and only that.
func TestConfig_CopyToClipboard(t *testing.T) {
	m := editorFor(t, "# a\nHost a\n    User x # who\n\nHost b\n    User y\n")
	m, cmd := m.update(k("c"))
	if msg, ok := runCmd(cmd).(statusMsg); !ok || msg.level != statusNotice || strings.Contains(hintsOf(m.bindings()), "copy") {
		t.Errorf("without a clipboard c should explain and stay out of the hints, got %#v", runCmd(cmd))
	}

	m.clip = 1 // any clipboard
	_, cmd = m.update(k("c"))
	if msg, ok := runCmd(cmd).(copyMsg); !ok || msg.text != "# a\nHost a\n    User x # who\n" || msg.what != "a" {
		t.Errorf("c on a host copies its block: %#v", runCmd(cmd))
	}
	m, _ = m.update(k("enter")) // the block's leading comment is its first line
	if _, cmd = m.update(k("c")); runCmd(cmd).(statusMsg).level != statusNotice {
		t.Errorf("c on a comment should explain: %#v", runCmd(cmd))
	}
	m, _ = m.update(k("down"))
	_, cmd = m.update(k("c"))
	if msg, ok := runCmd(cmd).(copyMsg); !ok || msg.text != "x" {
		t.Errorf("c on a parameter copies its value: %#v", runCmd(cmd))
	}
	if !strings.Contains(hintsOf(m.bindings()), "c copy value") {
		t.Errorf("hints = %q", hintsOf(m.bindings()))
	}
}

// Opening a value or a host pattern and pressing enter without typing leaves
// the config as it was: no cut at a length limit, no tab turned into a space,
// no unsaved mark.
func TestConfig_SubmittingAnUntouchedFieldChangesNothing(t *testing.T) {
	long := "ssh -W %h:%p " + strings.Repeat("x", 600)
	for _, tc := range []struct {
		name, body string
		keys       []string
	}{
		{"short value", "Host a\n    ProxyCommand ssh -W %h:%p jump\n", []string{"enter", "e"}},
		{"value over 512 characters", "Host a\n    ProxyCommand " + long + "\n", []string{"enter", "e"}},
		{"value with a tab", "Host a\n    ProxyCommand ssh\t-W %h:%p jump\n", []string{"enter", "e"}},
		{"wide value", "Host a\n    User 中文🔑\n", []string{"enter", "e"}},
		{"short host", "Host a b c\n    User x\n", []string{"r"}},
		{"host line over 512 characters", "Host " + strings.Repeat("alias-name ", 60) + "z\n    User x\n", []string{"r"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := editorFor(t, tc.body)
			for _, key := range tc.keys {
				m, _ = m.update(k(key))
			}
			if !m.capturing() {
				t.Fatal("no field opened")
			}
			m, _ = m.update(k("enter"))
			if got := string(config.Serialize(m.cfg)); got != tc.body || m.cfg.Modified {
				t.Errorf("modified=%v, %d bytes became %d:\n%.300q", m.cfg.Modified, len(tc.body), len(got), got)
			}
		})
	}

	// A long value is not cut while it is edited either.
	m := editorFor(t, "Host a\n    ProxyCommand "+long+"\n")
	for _, key := range []string{"enter", "e", "y", "enter"} {
		m, _ = m.update(k(key))
	}
	if v, _ := config.GetParam(&m.cfg.Blocks[0], "ProxyCommand"); v[0] != long+"y" {
		t.Errorf("the edited value is %d bytes, want %d", len(v[0]), len(long)+1)
	}
}

// A value of any length goes through the add-parameter form whole.
func TestConfig_AddParamTakesALongValue(t *testing.T) {
	long := "ssh -W %h:%p " + strings.Repeat("x", 600)
	m := editorFor(t, "Host a\n    User x\n")
	for _, key := range []string{"enter", "a", "ProxyCommand", "enter", long, "enter", "enter"} {
		m, _ = m.update(k(key))
	}
	if v, ok := config.GetParam(&m.cfg.Blocks[0], "ProxyCommand"); !ok || v[0] != long {
		t.Errorf("the added value is %d bytes, want %d", len(strings.Join(v, "")), len(long))
	}
}
