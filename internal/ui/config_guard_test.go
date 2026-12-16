package ui

import (
	"os"
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

// A save over a file that another program changed must ask first; y
// overwrites, n keeps the file, esc calls the save off. Either way short of y
// the file stays and the edits stay unsaved.
func TestConfig_SaveAsksBeforeOverwritingExternalChange(t *testing.T) {
	edit := func(t *testing.T) (Model, string) {
		t.Helper()
		m := press(t, fullModel(t), "3", "a", "mine", "enter")
		path := m.cfg.Path
		if err := os.WriteFile(path, []byte("Host edited-elsewhere\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		m = press(t, m, "s", "y")
		if m.confirm == nil || !strings.Contains(m.confirm.question, "changed on disk") {
			t.Fatal("save over an external change should ask to confirm")
		}
		if got, _ := os.ReadFile(path); string(got) != "Host edited-elsewhere\n" {
			t.Fatalf("file was written before the answer: %q", got)
		}
		return m, path
	}

	for _, key := range []string{"esc", "n"} {
		t.Run(key+" keeps the file", func(t *testing.T) {
			m, path := edit(t)
			m = press(t, m, key)
			if m.confirm != nil {
				t.Errorf("%s should close the question", key)
			}
			if got, _ := os.ReadFile(path); string(got) != "Host edited-elsewhere\n" {
				t.Errorf("file changed after %s: %q", key, got)
			}
			if !m.cfg.Modified {
				t.Error("the unsaved edit should still be pending")
			}
		})
	}

	t.Run("y overwrites", func(t *testing.T) {
		m, path := edit(t)
		want := string(config.Serialize(m.cfg))
		m = press(t, m, "y")
		if m.confirm != nil || m.cfg.Modified {
			t.Fatalf("question=%v Modified=%v after the confirmed save", m.confirm, m.cfg.Modified)
		}
		if got, _ := os.ReadFile(path); string(got) != want {
			t.Errorf("file = %q, want the editor's version %q", got, want)
		}
	})
}
