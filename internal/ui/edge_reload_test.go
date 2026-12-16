package ui

// A rescan after an outside change keeps the selected item and leaves nothing
// pointing at what is gone.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

func edgePrepend(t *testing.T, path, text string) {
	t.Helper()
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append([]byte(text), old...), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEdge_ReloadKeepsTheSelection(t *testing.T) {
	for _, tab := range []Screen{ScreenKeys, ScreenAudit, ScreenKnownHosts, ScreenBackup} {
		t.Run(tabLabels[tab], func(t *testing.T) {
			w := edgeStandard(t)
			m := edgeKeys(t, edgeGo(w.open(t, 80, 24, nil), tab), "down", "down")
			before := edgeSelected(m)
			if before == "" {
				t.Fatal("nothing is selected")
			}
			w.key(t, "aaa_new", "new")
			edgePrepend(t, filepath.Join(w.sshDir, "config"), "Host aaa-new\n    Port 70000\n\n")
			edgePrepend(t, filepath.Join(w.sshDir, "known_hosts"), "aaa-new.example "+edgeHostKey+"\n")
			if err := writeDummyBackups(w.vaultDir+"/backups", "2026-09-09_00-00-00.tar.age"); err != nil {
				t.Fatal(err)
			}
			m = edgePress(t, m, "tab", "shift+tab")
			if after := edgeSelected(m); after != before {
				t.Errorf("selected %q before the rescan, %q after", before, after)
			}
			edgeAssertFrame(t, m, 80, 24, tabLabels[tab])
		})
	}
}

func TestEdge_ReloadToEmptyLists(t *testing.T) {
	for _, tab := range []Screen{ScreenKeys, ScreenAudit, ScreenConfig, ScreenKnownHosts, ScreenBackup} {
		w := edgeStandard(t)
		m := edgeKeys(t, edgeGo(w.open(t, 80, 24, nil), tab), "G")
		for _, dir := range []string{w.sshDir, filepath.Join(w.vaultDir, "backups")} {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(w.sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		m = edgePress(t, m, "tab", "shift+tab")
		for _, key := range []string{"down", "enter", "esc", "d", "n", "c", "r", "esc", "G"} {
			m = edgeKeys(t, m, key)
			edgeAssertFrame(t, m, 80, 24, tabLabels[tab]+" "+key)
			if m.confirm != nil {
				t.Errorf("%s: %q asked %q with nothing on disk", tabLabels[tab], key, m.confirm.question)
				m = edgeKeys(t, m, "n")
			}
		}
	}
}

func TestEdge_ConfigCursorThroughOutsideEdits(t *testing.T) {
	const body = "Host one\n    User a\n\nHost twin\n    User b\n    Port 2\n\nHost twin\n    User c\n    Port 3\n\nHost last\n    User d\n"
	selected := func(m Model) string {
		c := m.top().(configModel)
		if c.cfg == nil || !c.hasBlock() {
			return ""
		}
		parts := []string{c.cfg.Blocks[c.block].Pattern}
		for _, tok := range c.cfg.Blocks[c.block].Tokens {
			if tok.Type == config.PARAM {
				parts = append(parts, tok.Key+"="+tok.Value)
			}
		}
		return strings.Join(parts, " ")
	}
	for _, tc := range []struct{ name, after, want string }{
		{"selected block edited", strings.Replace(body, "User d", "User e", 1), "last User=e"},
		{"block above removed", strings.Replace(body, "Host one\n    User a\n\n", "", 1), "last User=d"},
		{"selected block removed", strings.Replace(body, "\nHost last\n    User d\n", "", 1), "twin User=c Port=3"},
		{"everything removed", "", ""},
	} {
		w := edgeNewWorld(t, "")
		w.write(t, "config", body)
		m := edgeKeys(t, edgeGo(w.open(t, 80, 24, nil), ScreenConfig), "G")
		w.write(t, "config", tc.after)
		m = edgePress(t, m, "tab", "shift+tab")
		if got := selected(m); got != tc.want {
			t.Errorf("%s: selected %q, want %q", tc.name, got, tc.want)
		}
		edgeAssertFrame(t, m, 80, 24, tc.name)
	}
}

// A filter that matches nothing hides the selection for the length of a rescan.
func TestEdge_FilterSurvivesARescan(t *testing.T) {
	w := edgeStandard(t)
	for _, tab := range []Screen{ScreenKeys, ScreenAudit, ScreenConfig, ScreenKnownHosts} {
		m := edgeKeys(t, edgeGo(w.open(t, 80, 24, nil), tab), "down", "down")
		before := edgeSelected(m)
		m = edgeKeys(t, edgeType(t, edgeKeys(t, m, "/"), "zzz"), "enter")
		m = edgePress(t, m, "tab", "shift+tab")
		m = edgeKeys(t, m, "esc")
		if after := edgeSelected(m); after != before {
			t.Errorf("%s: %.60q before, %.60q after", tabLabels[tab], before, after)
		}
	}
}
