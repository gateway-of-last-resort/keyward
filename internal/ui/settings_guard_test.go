package ui

import (
	"os"
	"path/filepath"
	"testing"
)

// A password change takes about a second of argon2. A second Enter in that
// window used to start another change against the same file.
func TestSettings_ChangePassIgnoresKeysWhileRunning(t *testing.T) {
	m := newSettingsModel(filepath.Join(t.TempDir(), "master.key"), "/ssh", "/vault")
	m = enterChangePass(m)
	for _, in := range []string{"old", "new", "new"} {
		m, _ = m.update(k(in))
		m, _ = m.update(k("enter"))
	}
	if !m.changing {
		t.Fatal("submitting the form should mark the change as running")
	}

	m, cmd := m.update(k("enter"))
	if cmd != nil {
		t.Error("a second Enter started another password change")
	}

	m, _ = m.update(vaultErrMsg{err: os.ErrNotExist})
	if m.changing {
		t.Error("a finished change must accept input again")
	}
}
