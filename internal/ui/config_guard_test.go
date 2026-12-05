package ui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

// A save over a file that another program changed must ask first; a second "s"
// overwrites, anything else backs out without writing.
func TestConfig_SaveAsksBeforeOverwritingExternalChange(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	edit := func(t *testing.T) (configModel, string) {
		t.Helper()
		cfg, dir := loadConfig(t)
		path := filepath.Join(dir, "config")
		m := newConfigModel(cfg, dir, t.TempDir())
		config.AddBlock(cfg, "mine")
		if err := os.WriteFile(path, []byte("Host edited-elsewhere\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		m, _ = m.update(k("s"))
		if !m.confirmOverwrite || m.confirmPrompt() == "" {
			t.Fatal("save over an external change should ask to confirm")
		}
		if got, _ := os.ReadFile(path); string(got) != "Host edited-elsewhere\n" {
			t.Fatalf("file was written before the answer: %q", got)
		}
		return m, path
	}

	t.Run("esc cancels", func(t *testing.T) {
		m, path := edit(t)
		m, _ = m.update(k("esc"))
		if m.confirmOverwrite {
			t.Error("esc should withdraw the question")
		}
		if got, _ := os.ReadFile(path); string(got) != "Host edited-elsewhere\n" {
			t.Errorf("file changed after cancel: %q", got)
		}
		if !m.cfg.Modified {
			t.Error("the unsaved edit should still be pending")
		}
	})

	t.Run("second s overwrites", func(t *testing.T) {
		m, path := edit(t)
		m, _ = m.update(k("s"))
		if m.confirmOverwrite || m.cfg.Modified {
			t.Fatalf("confirmOverwrite=%v Modified=%v after the confirmed save", m.confirmOverwrite, m.cfg.Modified)
		}
		got, _ := os.ReadFile(path)
		if string(got) != string(config.Serialize(m.cfg)) {
			t.Errorf("file = %q, want the editor's version", got)
		}
	})
}
