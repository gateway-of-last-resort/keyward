package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	m, _ = m.navigate(navigateMsg{to: ScreenBackup})
	m.backupView.promptStep, m.backupView.restoreTarget = stepConfirm, "b.tar.age"
	if p := m.prompt(); !strings.Contains(p, "Unsaved changes in the config editor") {
		t.Fatalf("restore prompt = %q", p)
	}
}

// Restore acts on the backup under the cursor; the list shows no numbers and
// marks the selected row with the accent bar like every other list.
func TestBackup_RestoreUsesCursor(t *testing.T) {
	vaultDir := t.TempDir()
	backupsDir := filepath.Join(vaultDir, "backups")
	if err := writeDummyBackups(backupsDir, "a.tar.age", "b.tar.age"); err != nil {
		t.Fatal(err)
	}
	m := newBackupModel(t.TempDir(), vaultDir, nil)
	m.width, m.height = 80, 20
	m, _ = m.update(k("down"))

	view := m.view()
	if strings.Contains(view, "1.") || strings.Contains(view, "2.") {
		t.Errorf("backup list should not be numbered:\n%s", view)
	}
	selected := filepath.Base(m.backups[1])
	for _, line := range strings.Split(view, "\n") {
		if strings.Contains(line, selected) && !strings.HasPrefix(line, "▎") {
			t.Errorf("selected backup row lacks the accent bar: %q", line)
		}
	}

	m, cmd := m.update(k("r"))
	if cmd != nil || m.promptStep != stepConfirm || m.restoreTarget != m.backups[1] {
		t.Fatalf("r should ask to confirm the selected backup; step=%v target=%q", m.promptStep, m.restoreTarget)
	}
}

// Restore must not touch ~/.ssh without an explicit confirmation: r lands on
// stepConfirm; only "y" proceeds, anything else cancels.
func TestBackup_RestoreRequiresConfirmation(t *testing.T) {
	vaultDir := t.TempDir()
	backupsDir := filepath.Join(vaultDir, "backups")
	if err := writeDummyBackups(backupsDir, "a.tar.age", "b.tar.age"); err != nil {
		t.Fatal(err)
	}
	m := newBackupModel(t.TempDir(), vaultDir, nil)
	m, cmd := m.update(k("r"))

	// r must NOT restore straight away: it asks to confirm.
	if m.promptStep != stepConfirm {
		t.Fatalf("expected stepConfirm after selection; got %v", m.promptStep)
	}
	if cmd != nil {
		t.Fatalf("no command should run before confirmation; got %#v", runCmd(cmd))
	}
	if m.restoreTarget == "" {
		t.Fatal("restoreTarget should hold the chosen backup path")
	}

	// A non-y key cancels back to the menu without restoring.
	cancelled, cmd := m.update(k("n"))
	if cancelled.promptStep != stepIdle {
		t.Fatalf("n should cancel to stepIdle; got %v", cancelled.promptStep)
	}
	if cmd != nil {
		t.Fatalf("cancel must not run a command; got %#v", runCmd(cmd))
	}

	// "y" without an unlocked identity reports the locked vault instead of
	// restoring; the screen is only reachable after unlock.
	_, cmd = m.update(k("y"))
	if msg, ok := runCmd(cmd).(statusMsg); !ok || msg.level != statusError {
		t.Fatalf("y with a locked vault should only report an error; got %#v", runCmd(cmd))
	}
}
