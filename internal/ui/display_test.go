package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

const hostileText = "evil\x1b]52;c;cm0gLXJmIH4=\x07\u009b2J"

func assertNoControlBytes(t *testing.T, name, out string) {
	t.Helper()
	for _, b := range []byte{0x1b, 0x07, 0x9b} {
		if strings.IndexByte(out, b) >= 0 {
			t.Errorf("%s contains control byte %#x:\n%q", name, b, out)
		}
	}
}

// A parameter's key and value are free text off disk like host patterns and
// comment rows, so the editor must strip control characters from them too.
func TestConfig_StripControlCharsFromParams(t *testing.T) {
	c := config.ParseBytes("/ssh/config", []byte(
		"Host a\n    User "+hostileText+"\n    Bad"+hostileText+" value\n"))

	m := newConfigModel(&c, "/ssh", t.TempDir())
	m.width, m.height = 160, 20
	assertNoControlBytes(t, "hosts pane focused", m.view())

	m.paneRight = true
	for cursor := 0; cursor < 2; cursor++ {
		m.paramCursor = cursor
		assertNoControlBytes(t, "params pane focused", m.view())
	}
	if !strings.Contains(m.view(), "evil]52;c;cm0gLXJmIH4=2J") {
		t.Error("the printable part of the value should still be shown")
	}

	if got := string(config.Serialize(&c)); !strings.Contains(got, hostileText) {
		t.Error("display sanitizing must not change what is written back")
	}
}

func TestMessageArea_StripsControlChars(t *testing.T) {
	m := fullModel(t)
	m, _ = m.setStatus(statusError, "cannot read "+hostileText)
	assertNoControlBytes(t, "message area", strings.Join(m.messageLines(), "\n"))
}

func TestBackup_StripsControlCharsFromNames(t *testing.T) {
	vaultDir := t.TempDir()
	dir := filepath.Join(vaultDir, "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x\x1b[2J.tar.age"), nil, 0o600); err != nil {
		t.Skipf("file system refuses the name: %v", err)
	}

	m := newBackupModel("/ssh", vaultDir, nil)
	m.width, m.height = 100, 20
	assertNoControlBytes(t, "backup list", m.view())
}
