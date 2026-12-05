package ui

import (
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

func editorFor(t *testing.T, raw string) configModel {
	t.Helper()
	c := config.ParseBytes("/ssh/config", []byte(raw))
	m := newConfigModel(&c, "/ssh", t.TempDir())
	m.width, m.height = 118, 24
	return m
}

func patterns(c *config.Config) string {
	var out []string
	for _, b := range c.Blocks {
		out = append(out, b.Pattern)
	}
	return strings.Join(out, ",")
}

// The validator's findings reach the screen: a count in the header, a mark on
// the host and on the line, and the message under the line the cursor is on.
func TestConfig_ShowsValidatorFindings(t *testing.T) {
	m := editorFor(t, "Host ok\n    User a\n\nHost bad\n    User b\n    Port 99999\n")

	view := m.view()
	if !strings.Contains(view, "✗ 1") {
		t.Errorf("header should count one error:\n%s", view)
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

	// Fixing the value clears the finding at once.
	m, _ = m.update(k("e"))
	for range "99999" {
		m, _ = m.update(k("backspace"))
	}
	m, _ = m.update(k("2222"))
	m, _ = m.update(k("enter"))
	if view = m.view(); strings.Contains(view, "✗") {
		t.Errorf("finding should be gone after the fix:\n%s", view)
	}
}

func TestConfig_GlobalFindingHasItsOwnLine(t *testing.T) {
	m := editorFor(t, "StrictHostKeyChecking no\n\nHost a\n    User x\n")
	if view := m.view(); !strings.Contains(view, "before the first Host") {
		t.Errorf("a finding on a line outside every block must still be shown:\n%s", view)
	}
}

func TestConfig_HostFilter(t *testing.T) {
	m := editorFor(t, "Host web\n    HostName 10.0.0.1\n\nHost db\n    User postgres\n\nHost cache\n    User redis\n")

	m, _ = m.update(k("/"))
	if !m.isBusy() {
		t.Fatal("typing a filter must hold the global keys")
	}
	m, _ = m.update(k("postgres"))
	if got := m.visibleBlocks(); len(got) != 1 || m.cfg.Blocks[got[0]].Pattern != "db" {
		t.Fatalf("filter by User: visible = %v", got)
	}
	if m.cfg.Blocks[m.blockCursor].Pattern != "db" {
		t.Errorf("cursor should move to the only match, is on %q", m.cfg.Blocks[m.blockCursor].Pattern)
	}
	view := m.view()
	if strings.Contains(view, "cache") || !strings.Contains(view, "db") {
		t.Errorf("only the match should be listed:\n%s", view)
	}

	m, _ = m.update(k("enter"))
	if m.filtering || m.filter != "postgres" {
		t.Fatalf("enter keeps the filter: filtering=%v filter=%q", m.filtering, m.filter)
	}
	m, _ = m.update(k("K"))
	if got := patterns(m.cfg); got != "web,db,cache" {
		t.Errorf("reordering under a filter must be refused, order is %s", got)
	}

	m, cmd := m.update(k("esc"))
	if m.filter != "" || cmd != nil {
		t.Errorf("first esc clears the filter without leaving the screen (filter=%q)", m.filter)
	}

	m, _ = m.update(k("/"))
	m, _ = m.update(k("nomatch"))
	if m.hasBlock() {
		t.Error("no block is selected when nothing matches")
	}
	m, _ = m.update(k("enter"))
	m, _ = m.update(k("d"))
	m, _ = m.update(k("d"))
	if got := patterns(m.cfg); got != "web,db,cache" {
		t.Errorf("delete with nothing listed removed a block: %s", got)
	}
}

func TestConfig_DuplicateAndMoveHosts(t *testing.T) {
	m := editorFor(t, "Host a\n    User x\n\nHost b\n    User y\n\nHost *\n    User z\n")

	m, _ = m.update(k("c"))
	if got := m.addBlockInput.Value(); got != "a-copy" {
		t.Fatalf("copy should propose a name, got %q", got)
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
	if m.blockCursor != 1 || !m.cfg.Modified {
		t.Errorf("cursor=%d modified=%v, want the copy selected and the config modified", m.blockCursor, m.cfg.Modified)
	}

	m, _ = m.update(k("K"))
	if got := patterns(m.cfg); got != "a-copy,a,b,*" || m.blockCursor != 0 {
		t.Fatalf("after a move up: %s, cursor %d", got, m.blockCursor)
	}
	m, _ = m.update(k("K"))
	if got := patterns(m.cfg); got != "a-copy,a,b,*" {
		t.Errorf("moving past the top changed the order: %s", got)
	}
	m, _ = m.update(k("J"))
	if got := patterns(m.cfg); got != "a,a-copy,b,*" || m.blockCursor != 1 {
		t.Errorf("after a move down: %s, cursor %d", got, m.blockCursor)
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

	m, _ = m.update(k("c"))
	if got := m.addBlockInput.Value(); got != "user git" {
		t.Errorf("Match copy proposed %q, want the same condition", got)
	}
	m, _ = m.update(k("esc"))

	m, _ = m.update(k("/"))
	m, _ = m.update(k("web"))
	m, _ = m.update(k("enter"))
	m, _ = m.update(k("c"))
	m, _ = m.update(k("enter"))
	if m.filter != "web" || patterns(m.cfg) != "user git,web,web-copy,db" {
		t.Errorf("filter %q, blocks %s: want the filter kept and the copy after web", m.filter, patterns(m.cfg))
	}

	m, _ = m.update(k("c"))
	m.addBlockInput.SetValue("api")
	m, _ = m.update(k("enter"))
	if m.filter != "" || !m.hasBlock() || m.cfg.Blocks[m.blockCursor].Pattern != "api" {
		t.Errorf("filter %q, selected %q: want the filter cleared and the copy selected", m.filter, m.cfg.Blocks[m.blockCursor].Pattern)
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
		m.editInput.SetValue("9.9.9.9")
		m, cmd := m.update(k("enter"))
		if m.paneRight || m.hasBlock() {
			t.Fatalf("Parameters kept the focus on a hidden block (paneRight=%v)", m.paneRight)
		}
		if msg, ok := runCmd(cmd).(statusMsg); !ok || !strings.Contains(msg.text, "web no longer matches the filter") {
			t.Errorf("expected a notice, got %#v", runCmd(cmd))
		}
		for _, key := range []string{"a", "e", "t", "d", "d"} {
			m, _ = m.update(k(key))
		}
		if m.addingParam || m.editing || m.cfg.Blocks[0].Tokens[1].Value != "9.9.9.9" {
			t.Errorf("keys still acted on the hidden block: %q", m.cfg.Blocks[0].Tokens[1].Raw)
		}
	})

	t.Run("rename", func(t *testing.T) {
		m := editorFor(t, raw)
		for _, key := range []string{"/", "web", "enter", "r"} {
			m, _ = m.update(k(key))
		}
		m.renameInput.SetValue("api")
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
