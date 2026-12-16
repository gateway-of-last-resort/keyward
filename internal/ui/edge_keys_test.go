package ui

// Keys everywhere: esc at the top level, ends of lists and forms, operations
// that take no keys, ways out, the help, filters and pasted text.

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

// edgeQuits reports whether cmd ends the program.
func edgeQuits(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

func edgeBusy(m Model) Model {
	next, _ := m.Update(busyMsg{label: "creating backup", token: -1})
	return next.(Model)
}

func TestEdge_EscAtTopLevelDoesNothing(t *testing.T) {
	for name, w := range map[string]edgeWorld{"standard": edgeStandard(t), "empty": edgeNewWorld(t, "")} {
		for _, size := range [][2]int{{80, 24}, {140, 40}} {
			for _, tab := range tabScreens {
				m := edgeGo(w.open(t, size[0], size[1], nil), tab)
				before := m.View()
				for range 3 {
					next, cmd := m.Update(k("esc"))
					m = next.(Model)
					if cmd != nil && cmd() != nil {
						t.Errorf("%s %s %v: esc returned a command", name, tabLabels[tab], size)
					}
				}
				if m.active != tab || m.confirm != nil || len(m.layers[m.active]) != 0 || m.View() != before {
					t.Errorf("%s %s %v: esc changed the screen", name, tabLabels[tab], size)
				}
			}
		}
	}
}

// Every movement key, on every list, through the program.
func TestEdge_ListsNeverWrapAround(t *testing.T) {
	w := edgeStandard(t)
	params := func(m Model) string {
		if c, ok := m.top().(configModel); ok {
			return "param " + string(rune('0'+c.params.Cursor()))
		}
		return ""
	}
	for _, tc := range []struct {
		name  string
		open  edgeStep
		where func(Model) string
	}{
		{"keys", edgeOn(ScreenKeys), edgeSelected},
		{"audit", edgeOn(ScreenAudit), edgeSelected},
		{"config hosts", edgeOn(ScreenConfig), edgeSelected},
		{"config params", edgeOn(ScreenConfig, "down", "enter"), params},
		{"known hosts", edgeOn(ScreenKnownHosts), edgeSelected},
		{"backup", edgeOn(ScreenBackup), edgeSelected},
		{"settings", edgeOn(ScreenSettings), edgeSelected},
	} {
		m := edgeKeys(t, tc.open(t, w.open(t, 80, 24, nil)), "g")
		first := tc.where(m)
		m = edgeKeys(t, m, "up", "k", "pgup", "ctrl+u", "home", "g")
		if got := tc.where(m); got != first {
			t.Errorf("%s: moving up from the first row went from %q to %q", tc.name, first, got)
		}
		m = edgeKeys(t, m, "G")
		last := tc.where(m)
		if last == first {
			t.Errorf("%s: G did not leave the first row", tc.name)
		}
		m = edgeKeys(t, m, "down", "j", "pgdown", "ctrl+d", "end", "G")
		if got := tc.where(m); got != last {
			t.Errorf("%s: moving down from the last row went from %q to %q", tc.name, last, got)
		}
		edgeAssertFrame(t, m, 80, 24, tc.name)
	}
}

func TestEdge_DetailScrollNeverWraps(t *testing.T) {
	w := edgeStandard(t)
	// An entry with enough names to be taller than the window.
	var names []string
	for i := range 40 {
		names = append(names, fmt.Sprintf("alias-%02d.example.com", i))
	}
	w.write(t, "known_hosts", strings.Join(names, ",")+" "+edgeHostKey+"\n")
	// And a note that does the same for the key details.
	meta := map[string]storage.KeyMetadata{}
	for _, key := range w.open(t, 80, 24, nil).keys {
		meta[key.Fingerprint] = storage.KeyMetadata{Fingerprint: key.Fingerprint, Note: edgeLines(15)}
	}
	for _, tc := range []edgeMode{
		{name: "key details", do: edgeOn(ScreenKeys, "enter")},
		{name: "known hosts entry", do: edgeOn(ScreenKnownHosts, "enter")},
	} {
		m := tc.do(t, w.open(t, 80, 24, meta))
		top := m.View()
		m = edgeKeys(t, m, "up", "pgup", "g")
		if m.View() != top {
			t.Errorf("%s: moving up at the top changed the view", tc.name)
		}
		for range 40 {
			m = edgeKeys(t, m, "down")
		}
		bottom := m.View()
		if bottom == top {
			t.Errorf("%s: there is nothing to scroll", tc.name)
		}
		m = edgeKeys(t, m, "down", "pgdown", "G")
		if m.View() != bottom {
			t.Errorf("%s: moving down at the bottom changed the view", tc.name)
		}
		for range 40 {
			m = edgeKeys(t, m, "up")
		}
		if m.View() != top {
			t.Errorf("%s: scrolling back did not reach the top", tc.name)
		}
	}
}

func TestEdge_FormsNeverWrap(t *testing.T) {
	w := edgeStandard(t)
	for _, tc := range []edgeMode{
		{name: "generate", do: edgeOn(ScreenKeys, "a")},
		{name: "import", do: edgeOn(ScreenKeys, "i")},
		{name: "rotate", do: edgeOn(ScreenKeys, "enter", "r")},
		{name: "metadata", do: edgeOn(ScreenKeys, "enter", "e")},
		{name: "change password", do: edgeOn(ScreenSettings, "enter")},
		{name: "agent", do: edgeAgentForm},
		{name: "add host", do: edgeOn(ScreenConfig, "a")},
		{name: "add param", do: edgeOn(ScreenConfig, "enter", "a")},
	} {
		for _, size := range [][2]int{{80, 24}, {140, 40}} {
			m := tc.do(t, w.open(t, size[0], size[1], nil))
			if !m.top().capturing() {
				t.Errorf("%s %v: the form did not open", tc.name, size)
				continue
			}
			for _, move := range []string{"shift+tab", "tab", "up", "down"} {
				for range 12 {
					m = edgeKeys(t, m, move)
				}
				end := m.View()
				m = edgeKeys(t, m, move)
				if m.View() != end {
					t.Errorf("%s %v: %s past the end of the form changed it:\n%s", tc.name, size, move,
						strings.Join(edgePlain(m), "\n"))
				}
				edgeAssertFrame(t, m, size[0], size[1], tc.name+" after "+move)
			}
		}
	}
}

func TestEdge_BusyIgnoresKeys(t *testing.T) {
	w := edgeStandard(t)
	for _, tab := range tabScreens {
		m := edgeBusy(edgeGo(w.open(t, 80, 24, nil), tab))
		before := m.View()
		for _, key := range append(edgeOtherKeys(), k("y"), k("n"), k("esc")) {
			next, cmd := m.Update(key)
			m = next.(Model)
			if cmd != nil || m.View() != before {
				t.Errorf("%s: %q did something during an operation", tabLabels[tab], key.String())
				break
			}
		}
		edgeAssertFrame(t, m, 80, 24, tabLabels[tab]+" busy")
		if _, cmd := m.Update(edgeKeyMsg("ctrl+c")); !edgeQuits(cmd) {
			t.Errorf("%s: ctrl+c did not quit during an operation", tabLabels[tab])
		}
	}
}

// ctrl+c quits from anywhere; unsaved config edits make it two presses.
func TestEdge_CtrlCAlwaysGetsOut(t *testing.T) {
	w := edgeStandard(t)
	for _, s := range []edgeMode{
		{name: "list", do: edgeOn(ScreenKeys)},
		{name: "details", do: edgeOn(ScreenKeys, "enter")},
		{name: "filter", do: edgeOn(ScreenKeys, "/")},
		{name: "form", do: edgeOn(ScreenKeys, "a")},
		{name: "question", do: edgeOn(ScreenKeys, "d")},
		{name: "help", do: edgeOn(ScreenKeys, "?")},
		{name: "busy", do: func(t *testing.T, m Model) Model { return edgeBusy(m) }},
		{name: "too small", do: func(t *testing.T, m Model) Model { return edgeResize(m, 60, 20) }},
	} {
		m := s.do(t, w.open(t, 80, 24, nil))
		if _, cmd := m.Update(edgeKeyMsg("ctrl+c")); !edgeQuits(cmd) {
			t.Errorf("%s: ctrl+c did not quit", s.name)
		}
		m = s.do(t, edgeUnsaved(t, w.open(t, 80, 24, nil)))
		next, cmd := m.Update(edgeKeyMsg("ctrl+c"))
		if edgeQuits(cmd) {
			t.Errorf("%s: ctrl+c quit over unsaved edits without asking", s.name)
			continue
		}
		if _, cmd = next.Update(edgeKeyMsg("ctrl+c")); !edgeQuits(cmd) {
			t.Errorf("%s: a second ctrl+c did not quit", s.name)
		}
	}
}

func TestEdge_NoToQuittingReturnsToTheOperation(t *testing.T) {
	m := edgeBusy(edgeUnsaved(t, edgeStandard(t).open(t, 80, 24, nil)))
	next, _ := m.Update(edgeKeyMsg("ctrl+c"))
	next, cmd := next.Update(k("n"))
	if m = next.(Model); edgeQuits(cmd) || m.confirm != nil {
		t.Fatal("n does not close the question")
	}
	if !strings.Contains(edgeText(m), "creating backup") {
		t.Errorf("the operation is no longer shown:\n%s", strings.Join(edgePlain(m), "\n"))
	}
}

func TestEdge_HelpListsEveryKey(t *testing.T) {
	w := edgeStandard(t)
	for _, mode := range []edgeMode{
		{name: "keys", do: edgeOn(ScreenKeys)},
		{name: "details", do: edgeOn(ScreenKeys, "enter")},
		{name: "audit", do: edgeOn(ScreenAudit)},
		{name: "config hosts", do: edgeOn(ScreenConfig)},
		{name: "config params", do: edgeOn(ScreenConfig, "down", "enter")},
		{name: "known hosts", do: edgeOn(ScreenKnownHosts)},
		{name: "known hosts entry", do: edgeOn(ScreenKnownHosts, "enter")},
		{name: "backup", do: edgeOn(ScreenBackup)},
		{name: "settings", do: edgeOn(ScreenSettings)},
	} {
		m := mode.do(t, w.open(t, 80, 24, nil))
		top := m.top()
		bindings := top.bindings()
		if hb, ok := top.(helpBinder); ok {
			bindings = hb.helpBindings()
		}
		open := edgeKeys(t, m, "?")
		failed, _ := open.setStatus(statusError, strings.Repeat("a long failure reason that wraps ", 12))
		for name, mm := range map[string]Model{"": open, " under an error": failed} {
			if !mm.helpOpen {
				t.Errorf("%s: ? did not open the help", mode.name)
				continue
			}
			edgeAssertFrame(t, mm, 80, 24, mode.name+" help"+name)
			text := edgeText(mm)
			for _, b := range bindings {
				// Movement keys are listed once for every screen, under
				// their own names.
				want := b.Help().Desc
				if movement[b.Help().Key] {
					want = b.Help().Key
				}
				if b.Enabled() && !strings.Contains(text, want) {
					t.Errorf("%s%s: the help does not list %q %q", mode.name, name, b.Help().Key, b.Help().Desc)
				}
			}
			if !strings.Contains(text, "quit") {
				t.Errorf("%s%s: the help does not reach its last row", mode.name, name)
			}
		}
	}
}

func TestEdge_ClearingAFilterKeepsTheRowMovedTo(t *testing.T) {
	w := edgeStandard(t)
	for _, tc := range []struct {
		tab   Screen
		query string
	}{{ScreenKeys, "svc"}, {ScreenAudit, "svc"}, {ScreenKnownHosts, "host-1"}, {ScreenConfig, "work"}} {
		m := edgeKeys(t, edgeGo(w.open(t, 80, 24, nil), tc.tab), "/")
		m = edgeKeys(t, edgeType(t, m, tc.query), "enter", "down")
		moved := edgeSelected(m)
		if got := edgeSelected(edgeKeys(t, m, "esc")); got != moved {
			t.Errorf("%s: moved to %q in the filtered list, esc went to %q", tabLabels[tc.tab], moved, got)
		}
	}
}

func TestEdge_ConfigFilterWithNoMatchKeepsTheSelection(t *testing.T) {
	w := edgeStandard(t)
	for name, steps := range map[string]edgeStep{
		"esc while typing":       edgeThen(edgeOn(ScreenConfig, "/"), edgeTyped("zzz"), edgeOn(ScreenConfig, "esc")),
		"backspaced to nothing":  edgeThen(edgeOn(ScreenConfig, "/"), edgeTyped("z"), edgeOn(ScreenConfig, "backspace", "esc")),
		"reopened and cancelled": edgeThen(edgeOn(ScreenConfig, "/"), edgeTyped("zzz"), edgeOn(ScreenConfig, "enter", "/", "esc")),
	} {
		m := edgeKeys(t, edgeGo(w.open(t, 80, 24, nil), ScreenConfig), "down", "down")
		before := edgeSelected(m)
		m = steps(t, m)
		if after := edgeSelected(m); after != before {
			t.Errorf("%s: %q before, %q after", name, before, after)
		}
		edgeAssertFrame(t, m, 80, 24, name)
	}
}

func TestEdge_FilterQueryLongerThanWidth(t *testing.T) {
	w := edgeStandard(t)
	query := strings.Repeat("abcde", 25) + "END"
	for _, tab := range []Screen{ScreenKeys, ScreenAudit, ScreenConfig, ScreenKnownHosts} {
		for _, size := range [][2]int{{80, 24}, {140, 40}} {
			m := edgeKeys(t, edgeGo(w.open(t, size[0], size[1], nil), tab), "/")
			m = edgeType(t, m, query)
			edgeAssertFrame(t, m, size[0], size[1], tabLabels[tab]+" typing")
			if !strings.Contains(edgeText(m), "END") {
				t.Errorf("%s %v: the end of the query is not shown while typing", tabLabels[tab], size)
			}
			m = edgeKeys(t, m, "left", "left", "left")
			edgeAssertFrame(t, m, size[0], size[1], tabLabels[tab]+" cursor inside")
			m = edgeKeys(t, m, "home")
			edgeAssertFrame(t, m, size[0], size[1], tabLabels[tab]+" cursor home")
			m = edgeKeys(t, m, "enter")
			edgeAssertFrame(t, m, size[0], size[1], tabLabels[tab]+" kept")
			if !strings.Contains(edgeText(m), "esc clear") {
				t.Errorf("%s %v: the kept filter does not say how to clear it", tabLabels[tab], size)
			}
		}
	}
}

func TestEdge_PasteIntoFields(t *testing.T) {
	w := edgeStandard(t)
	paste := edgePaste("one\r\ntwo\tthree\x1b[31mred\x07\x00 " + strings.Repeat("z", 300) + "\n")
	for _, mode := range []edgeMode{
		{name: "keys filter", do: edgeOn(ScreenKeys, "/")},
		{name: "audit filter", do: edgeOn(ScreenAudit, "/")},
		{name: "config filter", do: edgeOn(ScreenConfig, "/")},
		{name: "known hosts filter", do: edgeOn(ScreenKnownHosts, "/")},
		{name: "generate name", do: edgeOn(ScreenKeys, "a", "down")},
		{name: "import path", do: edgeOn(ScreenKeys, "i")},
		{name: "rotate comment", do: edgeOn(ScreenKeys, "enter", "r")},
		{name: "add host", do: edgeOn(ScreenConfig, "a")},
		{name: "rename host", do: edgeOn(ScreenConfig, "r")},
		{name: "add param", do: edgeOn(ScreenConfig, "enter", "a")},
		{name: "edit param", do: edgeOn(ScreenConfig, "down", "enter", "e")},
		{name: "ssh dir", do: edgeOn(ScreenSettings, "down", "enter")},
	} {
		for _, size := range [][2]int{{80, 24}, {140, 40}} {
			m := mode.do(t, w.open(t, size[0], size[1], nil))
			if !m.top().capturing() {
				t.Errorf("%s: no field opened", mode.name)
				continue
			}
			next, _ := m.Update(paste)
			m = next.(Model)
			edgeAssertFrame(t, m, size[0], size[1], mode.name)
			if m.confirm != nil {
				t.Errorf("%s: a paste raised a question", mode.name)
			}
		}
	}
}
