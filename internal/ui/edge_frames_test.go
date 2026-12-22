package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

// edgeModes is every screen and layer of the program, reached from the key list.
func edgeModes() []edgeMode {
	long := strings.Repeat("a long error message with a path /Users/x/.ssh/deploy ", 8)
	busy := func(t *testing.T, m Model) Model {
		next, cmd := m.Update(busyMsg{label: "restoring from " + strings.Repeat("a-long-backup-name-", 12), token: 1})
		return applyUI(next.(Model), cmd)
	}
	failed := func(t *testing.T, m Model) Model {
		m, _ = m.setStatus(statusError, long)
		return m
	}
	run := func(keys ...string) edgeStep {
		return func(t *testing.T, m Model) Model { return edgePress(t, m, keys...) }
	}
	return []edgeMode{
		{"keys", edgeOn(ScreenKeys), true},
		{"keys end", edgeOn(ScreenKeys, "G"), true},
		{"keys filter typing", edgeThen(edgeOn(ScreenKeys, "/"), edgeTyped("svc")), true},
		{"keys filter no match", edgeThen(edgeOn(ScreenKeys, "/"), edgeTyped("zzz"), edgeOn(ScreenKeys, "enter")), false},
		{"keys help", edgeOn(ScreenKeys, "?"), false},
		{"keys error", edgeThen(edgeOn(ScreenKeys), failed), true},
		{"keys busy", edgeThen(edgeOn(ScreenKeys), busy), false},
		{"keys delete question", edgeOn(ScreenKeys, "d"), true},
		{"detail", edgeOn(ScreenKeys, "enter"), false},
		{"detail delete question", edgeOn(ScreenKeys, "enter", "d"), false},
		{"detail help", edgeOn(ScreenKeys, "enter", "?"), false},
		{"detail rotate form", edgeOn(ScreenKeys, "enter", "r"), true},
		{"detail rotate error", edgeOn(ScreenKeys, "enter", "r", "down", "down", "down", "enter"), true},
		{"detail meta form", edgeOn(ScreenKeys, "enter", "e"), true},
		{"detail meta note", edgeOn(ScreenKeys, "enter", "e", "down"), false},
		{"generate", edgeOn(ScreenKeys, "a"), true},
		{"generate rsa end", edgeOn(ScreenKeys, "a", "right", "down", "down", "down", "down", "down", "down", "down", "down"), true},
		{"generate errors", edgeOn(ScreenKeys, "a", "down", "down", "down", "down", "down", "down", "down", "enter"), true},
		{"import", edgeOn(ScreenKeys, "i"), true},
		{"import error", edgeThen(edgeOn(ScreenKeys, "i"), edgeTyped("/no/such/file"), run("enter", "enter")), true},
		{"generate name taken", edgeThen(edgeOn(ScreenKeys, "a", "down", "down", "down"), edgeTyped("x"),
			edgeOn(ScreenKeys, "down", "down", "down", "space", "down"), run("enter")), true},
		{"agent form", edgeAgentForm, true},
		{"agent form error", edgeThen(edgeAgentForm, edgeOn(ScreenKeys, "enter", "enter")), true},
		{"audit", edgeOn(ScreenAudit), true},
		{"audit end", edgeOn(ScreenAudit, "G"), true},
		{"audit filter", edgeThen(edgeOn(ScreenAudit, "/"), edgeTyped("svc")), true},
		{"audit leftover question", edgeThen(edgeOn(ScreenAudit, "/"), edgeTyped("leftover"), edgeOn(ScreenAudit, "enter", "d")), true},
		{"config", edgeOn(ScreenConfig), true},
		{"config end", edgeOn(ScreenConfig, "G"), true},
		{"config params", edgeOn(ScreenConfig, "down", "down", "enter"), true},
		{"config filter", edgeThen(edgeOn(ScreenConfig, "/"), edgeTyped("work")), true},
		{"config add host", edgeThen(edgeOn(ScreenConfig, "a"), edgeTyped("new-host")), true},
		{"config rename", edgeOn(ScreenConfig, "down", "r"), true},
		{"config duplicate", edgeOn(ScreenConfig, "down", "C"), true},
		{"config edit value", edgeOn(ScreenConfig, "down", "down", "enter", "e"), true},
		{"config add param", edgeOn(ScreenConfig, "enter", "a"), true},
		{"config delete question", edgeOn(ScreenConfig, "d"), true},
		{"config quit question", edgeThen(edgeOn(ScreenConfig), edgeUnsaved, edgeOn(ScreenConfig, "q")), true},
		{"config unsaved", edgeThen(edgeOn(ScreenConfig), edgeUnsaved), true},
		{"config help", edgeOn(ScreenConfig, "?"), false},
		{"config params help", edgeOn(ScreenConfig, "enter", "?"), false},
		{"known hosts", edgeOn(ScreenKnownHosts), true},
		{"known hosts end", edgeOn(ScreenKnownHosts, "G"), true},
		{"known hosts details", edgeOn(ScreenKnownHosts, "enter"), false},
		{"known hosts forget question", edgeOn(ScreenKnownHosts, "d"), true},
		{"backup", edgeOn(ScreenBackup), true},
		{"backup restore question", edgeOn(ScreenBackup, "r"), true},
		{"backup busy", edgeThen(edgeOn(ScreenBackup), busy), false},
		{"settings", edgeOn(ScreenSettings), true},
		{"settings ssh dir", edgeOn(ScreenSettings, "down", "enter"), true},
		{"settings password", edgeOn(ScreenSettings, "enter"), true},
		{"settings password error", edgeOn(ScreenSettings, "enter", "enter", "enter", "enter", "enter"), true},
		{"settings theme", edgeOn(ScreenSettings, "down", "down", "enter"), true},
	}
}

// Stricter than TestFrame_FitsTheTerminal: every row is exactly as wide as the
// terminal, and the focus stays on screen.
func TestEdge_EveryModeFitsEverySize(t *testing.T) {
	w := edgeStandard(t)
	for _, size := range [][2]int{{80, 24}, {139, 40}, {140, 40}, {400, 120}} {
		for _, mode := range edgeModes() {
			t.Run(fmt.Sprintf("%dx%d/%s", size[0], size[1], mode.name), func(t *testing.T) {
				m := mode.do(t, w.open(t, size[0], size[1], nil))
				for _, bad := range edgeFrame(m, size[0], size[1]) {
					t.Error(bad)
				}
				if mode.cursor && !edgeFocusShows(m) {
					t.Errorf("no selected row or focused field on screen:\n%s", strings.Join(edgePlain(m), "\n"))
				}
			})
		}
	}
}

// A layer opened on a wide terminal survives shrinking, through a too small
// size, and growing back.
func TestEdge_ResizeMidLayer(t *testing.T) {
	w := edgeStandard(t)
	sizes := [][2]int{{80, 24}, {79, 23}, {141, 40}, {220, 60}}
	for _, mode := range edgeModes() {
		t.Run(mode.name, func(t *testing.T) {
			m := mode.do(t, w.open(t, 220, 60, nil))
			layers := len(m.layers[m.active])
			confirm, busy, help := m.confirm != nil, m.busy, m.helpOpen
			for _, size := range sizes {
				m = edgeResize(m, size[0], size[1])
				for _, bad := range edgeFrame(m, size[0], size[1]) {
					t.Errorf("at %dx%d: %s", size[0], size[1], bad)
				}
				if size[0] >= minWidth && size[1] >= minHeight && mode.cursor && !edgeFocusShows(m) {
					t.Errorf("at %dx%d: the focus is off screen", size[0], size[1])
				}
			}
			if len(m.layers[m.active]) != layers || (m.confirm != nil) != confirm || m.busy != busy || m.helpOpen != help {
				t.Errorf("state changed by resizing: layers %d->%d, confirm %v->%v, busy %q->%q, help %v->%v",
					layers, len(m.layers[m.active]), confirm, m.confirm != nil, busy, m.busy, help, m.helpOpen)
			}
		})
	}
}

func TestEdge_SplitThreshold(t *testing.T) {
	w := edgeStandard(t)
	for _, tab := range []Screen{ScreenKeys, ScreenAudit, ScreenKnownHosts} {
		for _, width := range []int{139, 140} {
			m := edgeGo(w.open(t, width, 40, nil), tab)
			split := false
			for _, l := range edgePlain(m)[3:] {
				// Two borders and the divider.
				if strings.Count(l, "│") >= 3 {
					split = true
				}
			}
			if want := width >= 140; split != want {
				t.Errorf("%s at %d columns: split pane %v, want %v", tabLabels[tab], width, split, want)
			}
		}
	}
}

func TestEdge_TooSmallAtExtremeSizes(t *testing.T) {
	w := edgeStandard(t)
	for _, size := range [][2]int{{79, 23}, {20, 5}, {10, 40}, {400, 10}} {
		m := edgeResize(w.open(t, 100, 30, nil), size[0], size[1])
		edgeAssertFrame(t, m, size[0], size[1], "notice")
		before := m.active
		m = edgeKeys(t, m, "tab", "2", "enter", "d", "?", "/", "a")
		if m.active != before || m.helpOpen || m.confirm != nil || len(m.layers[m.active]) != 0 {
			t.Errorf("%dx%d: a key acted behind the notice", size[0], size[1])
		}
		if _, cmd := m.Update(k("q")); cmd == nil {
			t.Errorf("%dx%d: q does not quit", size[0], size[1])
		}
	}
}

func TestEdge_FocusedFieldStaysOnScreenUnderAnError(t *testing.T) {
	w := edgeStandard(t)
	for _, tc := range []edgeMode{
		{name: "generate", do: edgeOn(ScreenKeys, "a")},
		{name: "generate rsa", do: edgeOn(ScreenKeys, "a", "right")},
		{name: "import", do: edgeOn(ScreenKeys, "i")},
		{name: "rotate", do: edgeOn(ScreenKeys, "enter", "r")},
		{name: "metadata", do: edgeOn(ScreenKeys, "enter", "e")},
		{name: "change password", do: edgeOn(ScreenSettings, "enter")},
		{name: "agent", do: edgeAgentForm},
		{name: "add host", do: edgeOn(ScreenConfig, "a")},
		{name: "rename host", do: edgeOn(ScreenConfig, "r")},
		{name: "add param", do: edgeOn(ScreenConfig, "enter", "a")},
		{name: "edit param", do: edgeOn(ScreenConfig, "down", "enter", "e")},
		{name: "ssh dir", do: edgeOn(ScreenSettings, "down", "enter")},
	} {
		m := tc.do(t, w.open(t, 80, 24, nil))
		if !m.top().capturing() {
			t.Errorf("%s: the form did not open", tc.name)
			continue
		}
		m, _ = m.setStatus(statusError, strings.Repeat("a long failure reason that wraps ", 12))
		for i := range 8 {
			edgeAssertFrame(t, m, 80, 24, tc.name)
			if !edgeFocusShows(m) {
				t.Errorf("%s: after %d tabs the focus is off screen:\n%s", tc.name, i, strings.Join(edgePlain(m), "\n"))
				break
			}
			m = edgeKeys(t, m, "tab")
		}
	}
}

// A button has no accent bar, so with colour on its row must change when the
// focus reaches it.
func TestEdge_FocusedButtonLooksDifferent(t *testing.T) {
	old := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(0) // termenv.TrueColor, termenv is only an indirect dependency
	t.Cleanup(func() { lipgloss.SetColorProfile(old) })

	w := edgeStandard(t)
	button := func(m Model, label string) string {
		for _, l := range strings.Split(m.View(), "\n") {
			for _, part := range strings.Split(stripANSI(l), "│") {
				if strings.TrimSpace(part) == label {
					return l
				}
			}
		}
		return ""
	}
	modes := append(edgeSecretFields()[:3],
		edgeMode{name: "generate", do: edgeOn(ScreenKeys, "a")},
		edgeMode{name: "import", do: edgeOn(ScreenKeys, "i")},
		edgeMode{name: "rotate", do: edgeOn(ScreenKeys, "enter", "r")},
		edgeMode{name: "metadata", do: edgeOn(ScreenKeys, "enter", "e")},
		edgeMode{name: "agent", do: edgeAgentForm},
		edgeMode{name: "add parameter", do: edgeOn(ScreenConfig, "enter", "a")})
	for _, mode := range modes {
		for _, width := range []int{80, 140} {
			m := mode.do(t, w.open(t, width, 40, nil))
			label := ""
			for _, l := range edgeButtonLabels {
				if button(m, l) != "" {
					label = l
				}
			}
			if label == "" {
				t.Errorf("%s at %d columns: no button on screen", mode.name, width)
				continue
			}
			before, after := "", ""
			for range 12 {
				if edgeOnButton(m) {
					after = button(m, label)
					break
				}
				before = button(m, label)
				m = edgeKeys(t, m, "down")
			}
			switch {
			case before == "" || after == "":
				t.Errorf("%s at %d columns: the button is not reached", mode.name, width)
			case before == after:
				t.Errorf("%s at %d columns: the focused button looks like the unfocused one", mode.name, width)
			}
		}
	}
}
