package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/config"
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
		backups: app.ListBackups(vaultDir), spinner: newSpinner()}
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
	selected := m.backupView.backups[1].Name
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

func TestBackup_ShowsDateAndSize(t *testing.T) {
	m := backupScreen(t, "a.tar.age")
	path := m.backups[0].Path
	when := time.Date(2025, 3, 4, 5, 6, 0, 0, time.Local)
	if err := os.WriteFile(path, make([]byte, 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
	m.backups = app.ListBackups(m.vaultDir)
	view := m.refreshAll().propagateSize().backupView.view()
	for _, want := range []string{"a.tar.age", "2025-03-04 05:06", "2.0 KB"} {
		if !strings.Contains(view, want) {
			t.Errorf("view lacks %q:\n%s", want, view)
		}
	}
}

func TestBackup_CursorDoesNotWrapAndFollowsItsBackup(t *testing.T) {
	m := press(t, backupScreen(t, "a.tar.age", "b.tar.age"), "up")
	if m.backupView.list.Cursor() != 0 {
		t.Errorf("up at the top moves to %d", m.backupView.list.Cursor())
	}
	m = press(t, m, "down", "down")
	if m.backupView.list.Cursor() != 1 {
		t.Errorf("down at the end moves to %d", m.backupView.list.Cursor())
	}

	// A newer backup appears above the selected one.
	if err := writeDummyBackups(filepath.Join(m.vaultDir, "backups"), "c.tar.age"); err != nil {
		t.Fatal(err)
	}
	m.backups = app.ListBackups(m.vaultDir)
	m = m.refreshAll()
	if b, _ := m.backupView.selected(); b.Name != "a.tar.age" {
		t.Errorf("selected %q, want a.tar.age", b.Name)
	}
}

func TestBackup_ACreatesOne(t *testing.T) {
	m := backupScreen(t)
	if err := os.WriteFile(filepath.Join(m.sshDir, "config"), []byte("Host x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m = press(t, m, "a")
	if m.status.level != statusSuccess || !strings.Contains(m.status.text, "backup saved") {
		t.Fatalf("status = %+v", m.status)
	}
	if len(m.backupView.backups) != 1 {
		t.Errorf("backups listed = %d, want 1", len(m.backupView.backups))
	}
}

func TestBackup_DeleteAsksFirst(t *testing.T) {
	m := backupScreen(t, "a.tar.age")
	path := m.backups[0].Path
	m = press(t, m, "d")
	if m.confirm == nil || !strings.Contains(m.confirm.question, "a.tar.age") {
		t.Fatalf("question = %+v", m.confirm)
	}
	m = press(t, m, "y")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the backup should be gone: %v", err)
	}
	if m.status.text != "backup deleted" || len(m.backupView.backups) != 0 {
		t.Errorf("status = %q, listed = %d", m.status.text, len(m.backupView.backups))
	}
}

func TestBackup_Empty(t *testing.T) {
	m := backupScreen(t)
	if view := m.backupView.view(); !strings.Contains(view, "no backups · press a to create one") {
		t.Errorf("view = %q", view)
	}
	if hints := hintsOf(m.backupView.bindings()); strings.Contains(hints, "restore") || strings.Contains(hints, "delete") {
		t.Errorf("hints offer actions on nothing: %q", hints)
	}
	for _, key := range []string{"r", "d"} {
		after := press(t, m, key)
		if after.confirm != nil || after.status.level != statusNotice {
			t.Errorf("%s on an empty list: question=%v status=%+v", key, after.confirm, after.status)
		}
	}
}

// a with unsaved config edits asks first: y saves them and backs up, n backs
// up the file as it is and keeps the edits, esc calls it off.
func TestBackup_AsksAboutUnsavedConfig(t *testing.T) {
	for _, answer := range []string{"y", "n", "esc"} {
		t.Run(answer, func(t *testing.T) {
			m := fullModel(t)
			id, err := age.GenerateX25519Identity()
			if err != nil {
				t.Fatal(err)
			}
			m.identity = id
			m = press(t, m, "5")
			config.AddParam(&m.cfg.Blocks[0], "Port", "2200")
			m.cfg.Modified = true
			m = m.refreshAll()

			m = press(t, m, "a")
			if m.confirm == nil || !strings.Contains(m.confirm.question, "unsaved changes the backup would miss") {
				t.Fatalf("question = %+v", m.confirm)
			}
			hints := strings.Join(m.hintsBar(), " ")
			for _, want := range []string{"y save first", "n back up without them", "esc cancel"} {
				if !strings.Contains(hints, want) {
					t.Errorf("hints lack %q: %q", want, hints)
				}
			}
			if len(m.backupView.backups) != 0 {
				t.Fatal("nothing may run before the answer")
			}

			m = press(t, m, answer)
			saved, err := os.ReadFile(filepath.Join(m.sshDir, "config"))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(saved), "2200"); got != (answer == "y") {
				t.Errorf("config on disk:\n%s", saved)
			}
			if m.cfg.Modified != (answer != "y") {
				t.Errorf("Modified = %v", m.cfg.Modified)
			}
			want := 1
			if answer == "esc" {
				want = 0
			}
			if len(m.backupView.backups) != want || m.confirm != nil {
				t.Errorf("backups = %d, status = %q, question = %+v",
					len(m.backupView.backups), m.status.text, m.confirm)
			}
		})
	}
}
