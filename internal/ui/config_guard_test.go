package ui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

// A save over a file that another program changed must ask first; y
// overwrites, n or esc backs out without writing.
func TestConfig_SaveAsksBeforeOverwritingExternalChange(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	edit := func(t *testing.T) (Model, string) {
		t.Helper()
		cfg, dir := loadConfig(t)
		path := filepath.Join(dir, "config")
		m := Model{active: ScreenConfig, sshDir: dir, vaultDir: t.TempDir(), cfg: cfg, width: 100, height: 30}
		m.cfgEditor = newConfigModel(cfg, dir, t.TempDir())
		m = m.propagateSize()
		config.AddBlock(cfg, "mine")
		cfg.Modified = true
		if err := os.WriteFile(path, []byte("Host edited-elsewhere\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		m = press(t, m, "s")
		if m.confirm == nil {
			t.Fatal("save over an external change should ask to confirm")
		}
		if got, _ := os.ReadFile(path); string(got) != "Host edited-elsewhere\n" {
			t.Fatalf("file was written before the answer: %q", got)
		}
		return m, path
	}

	t.Run("esc cancels", func(t *testing.T) {
		m, path := edit(t)
		m = press(t, m, "esc")
		if m.confirm != nil {
			t.Error("esc should withdraw the question")
		}
		if got, _ := os.ReadFile(path); string(got) != "Host edited-elsewhere\n" {
			t.Errorf("file changed after cancel: %q", got)
		}
		if !m.cfg.Modified {
			t.Error("the unsaved edit should still be pending")
		}
	})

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
