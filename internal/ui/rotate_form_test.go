package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
)

// Rotating with both passphrase fields empty writes an unencrypted key, which
// the audit then reports as Critical. The form says so once and proceeds only
// on a second Enter.
func TestRotate_EmptyPassphraseAsksOnce(t *testing.T) {
	open := func() rotateFormModel {
		m := newRotateForm(usableKey, nil).setSize(78, 20).(rotateFormModel)
		m, _ = formKeys(m, "enter", "enter", "enter") // to the button
		return m
	}

	t.Run("second enter rotates", func(t *testing.T) {
		m, cmd := formKeys(open(), "enter")
		if cmd != nil {
			t.Fatal("the first Enter with no passphrase must only warn")
		}
		if !strings.Contains(m.view(), "the key will be unencrypted, enter again to rotate") {
			t.Fatalf("warning not shown in full:\n%s", m.view())
		}
		_, cmd = formKeys(m, "enter")
		if got := busyLabel(cmd); got != "rotating id_ok" {
			t.Fatalf("the second Enter should start the rotation, busy label = %q", got)
		}
	})

	t.Run("typing withdraws the warning", func(t *testing.T) {
		m, _ := formKeys(open(), "enter", "up", "x")
		if m.warned || strings.Contains(m.view(), "unencrypted") {
			t.Fatalf("warning should clear on input:\n%s", m.view())
		}
	})

	t.Run("a passphrase needs no confirmation", func(t *testing.T) {
		m, cmd := formKeys(newRotateForm(usableKey, nil), "enter", "secret", "enter", "secret", "enter", "enter")
		if busyLabel(cmd) == "" {
			t.Fatal("matching passphrases should rotate at once")
		}
		if m.form.Value(detailFieldPassphrase) != "" || m.form.Value(detailFieldConfirm) != "" {
			t.Fatal("the form still holds the passphrase")
		}
	})

	t.Run("a mismatch starts over", func(t *testing.T) {
		m, cmd := formKeys(newRotateForm(usableKey, nil), "enter", "one", "enter", "two", "enter", "enter")
		if cmd != nil || m.form.Error(detailFieldPassphrase) != "passphrases do not match" {
			t.Fatalf("want an error and nothing run, got %q", m.form.Error(detailFieldPassphrase))
		}
		if m.form.Value(detailFieldPassphrase) != "" || m.form.Value(detailFieldConfirm) != "" ||
			m.form.Focused() != detailFieldPassphrase {
			t.Fatalf("both fields should be empty, with the focus on the first: %q", m.form.Focused())
		}
	})
}

// The whole path: open the form over the details, rotate, land on the details
// of the new key.
func TestRotate_ThroughTheProgram(t *testing.T) {
	dir := t.TempDir()
	sshDir, vaultDir := filepath.Join(dir, ".ssh"), filepath.Join(dir, ".keyward")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	old, err := keys.GenerateKeys(sshDir, keys.GenerateOptions{
		Algorithm: keys.AlgorithmEd25519, Filename: "id_x", AllowEmptyPassphrase: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ks, err := keys.Parse(sshDir)
	if err != nil {
		t.Fatal(err)
	}
	m := New(ks, nil, audit.Run(ks, nil, sshDir), sshDir, vaultDir)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m = next.(Model)
	m.active = ScreenKeys

	m = press(t, m, "enter", "r", "enter", "enter", "enter", "enter")
	topIs[rotateFormModel](t, m)
	m = press(t, m, "enter")

	d := topIs[keyDetailModel](t, m)
	if d.key.Fingerprint == old.Fingerprint {
		t.Error("the details should show the new key")
	}
	if _, err := os.Stat(filepath.Join(sshDir, "id_x.bak")); err != nil {
		t.Errorf("the old private key should be kept: %v", err)
	}
	if !strings.Contains(m.status.text, "key rotated") {
		t.Errorf("message = %q", m.status.text)
	}
}
