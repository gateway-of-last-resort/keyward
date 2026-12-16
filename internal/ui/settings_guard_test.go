package ui

import (
	"os"
	"path/filepath"
	"testing"
)

// A password change takes about a second of argon2. A second Enter in that
// window used to start another change against the same file.
func TestSettings_ChangePassIgnoresKeysWhileRunning(t *testing.T) {
	m := newPasswordModel(filepath.Join(t.TempDir(), "master.key"))
	m, cmd := typePasswords(m, "old", "enter", "new", "enter", "new", "enter", "enter")
	if !m.changing || cmd == nil {
		t.Fatal("submitting the form should start the change")
	}

	for _, key := range []string{"enter", "esc"} {
		if _, cmd := typePasswords(m, key); cmd != nil {
			t.Errorf("%s while the change runs started something", key)
		}
	}

	m, _ = m.update(vaultErrMsg{err: os.ErrNotExist})
	if m.changing {
		t.Error("a finished change must accept input again")
	}
}
