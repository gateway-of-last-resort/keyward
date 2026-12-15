package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

// writeDummyBackups creates placeholder backup files in dir (newest behaviour
// is irrelevant for bounds testing: only the count and ordering matter).
func writeDummyBackups(dir string, names ...string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0600); err != nil {
			return err
		}
	}
	return nil
}

// TestRestore_ReloadsStore guards against silent metadata loss: after a restore
// overwrites metadata.age, the in-memory store must be reloaded from it, otherwise
// the restored entries are invisible and the next Save clobbers the restored file.
func TestRestore_ReloadsStore(t *testing.T) {
	dir := t.TempDir()
	vaultDir := filepath.Join(dir, ".keyward")
	if err := storage.Init(vaultDir); err != nil {
		t.Fatal(err)
	}
	id, err := crypto.InitMasterKey(filepath.Join(vaultDir, "master.key"), "pw")
	if err != nil {
		t.Fatal(err)
	}

	// The on-disk metadata.age (as if just restored) carries an entry.
	restored := storage.Store{Keys: map[string]storage.KeyMetadata{}}
	if err := storage.Put(&restored, storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "restored"}); err != nil {
		t.Fatal(err)
	}
	if err := storage.Save(&restored, vaultDir, id); err != nil {
		t.Fatal(err)
	}

	// The model still holds the stale, empty store it loaded at unlock.
	stale := storage.Store{Keys: map[string]storage.KeyMetadata{}}
	m := Model{
		active:     ScreenBackup,
		identity:   id,
		vaultDir:   vaultDir,
		sshDir:     dir,
		store:      &stale,
		backupView: newBackupModel(dir, vaultDir, id),
	}

	next, _ := m.Update(backupResultMsg{restored: true})
	m = next.(Model)

	if _, err := storage.Get(*m.store, "SHA256:x"); err != nil {
		t.Fatalf("store not reloaded after restore: %v", err)
	}
}

func TestRestorePrompt_MentionsUnsavedConfig(t *testing.T) {
	m := fullModel(t)
	m.cfg.Modified = true
	m = m.refreshAll()
	if q := m.backupView.restoreQuestion("b.tar.age"); !strings.Contains(q, "Unsaved changes in the config editor") {
		t.Fatalf("restore question = %q", q)
	}
}

func backupScreen(t *testing.T, names ...string) Model {
	t.Helper()
	vaultDir := t.TempDir()
	if err := writeDummyBackups(filepath.Join(vaultDir, "backups"), names...); err != nil {
		t.Fatal(err)
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	m := Model{active: ScreenBackup, sshDir: t.TempDir(), vaultDir: vaultDir, identity: id, width: 100, height: 30,
		backups: app.ListBackups(vaultDir)}
	return m.refreshAll()
}

// Restore acts on the backup under the cursor; the list shows no numbers and
// marks the selected row with the accent bar like every other list.
func TestBackup_RestoreUsesCursor(t *testing.T) {
	m := press(t, backupScreen(t, "a.tar.age", "b.tar.age"), "down")
	view := m.backupView.view()
	if strings.Contains(view, "1.") || strings.Contains(view, "2.") {
		t.Errorf("backup list should not be numbered:\n%s", view)
	}
	selected := filepath.Base(m.backupView.backups[1])
	for _, line := range strings.Split(view, "\n") {
		if strings.Contains(line, selected) && !strings.HasPrefix(line, "▎") {
			t.Errorf("selected backup row lacks the accent bar: %q", line)
		}
	}
	m = press(t, m, "r")
	if m.confirm == nil || !strings.Contains(m.confirm.question, selected) {
		t.Fatalf("r should ask about the selected backup %s; question = %+v", selected, m.confirm)
	}
}

// Restore must not touch ~/.ssh without an explicit yes: r asks, n drops the
// question, other keys do nothing, and only y runs the restore.
func TestBackup_RestoreRequiresConfirmation(t *testing.T) {
	m := press(t, backupScreen(t, "a.tar.age", "b.tar.age"), "r")
	if m.confirm == nil {
		t.Fatal("r must ask before restoring")
	}
	m = press(t, m, "x", "d")
	if m.confirm == nil || m.status.level == statusError && m.status.text != "" {
		t.Fatal("keys other than y and n must leave the question open and run nothing")
	}
	m = press(t, m, "n")
	if m.confirm != nil || m.status.text != "" {
		t.Fatalf("n cancels without running anything; status = %q", m.status.text)
	}
	m = press(t, m, "r", "y")
	if m.status.level != statusError || !strings.Contains(m.status.text, "restore failed") {
		t.Fatalf("y runs the restore (which fails on the dummy archive): %q", m.status.text)
	}
}
