package ui

// What reaches the disk and the backup archive when a backup is asked for while
// the config editor holds edits.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/config"
)

type edgeSave struct {
	w    edgeWorld
	path string
	disk string // what the file held before the edit
}

// edgeEdited opens a world whose config editor holds one unsaved edit: the host
// "added".
func edgeEdited(t *testing.T) (edgeSave, Model) {
	t.Helper()
	w := edgeNewWorld(t, "")
	w.key(t, "id_ed25519", "me")
	s := edgeSave{w: w, disk: "Host kept\n    User me\n"}
	s.path = w.write(t, "config", s.disk)
	m := edgeKeys(t, edgeGo(w.open(t, 80, 24, nil), ScreenConfig), "a")
	m = edgeKeys(t, edgeType(t, m, "added"), "enter")
	if m.cfg == nil || !m.cfg.Modified {
		t.Fatalf("no unsaved edit:\n%s", strings.Join(edgePlain(m), "\n"))
	}
	return s, m
}

func (s edgeSave) file(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// backedUp is the config inside the backups made, "" when there is none.
func (s edgeSave) backedUp(t *testing.T, m Model) string {
	t.Helper()
	backups := app.ListBackups(s.w.vaultDir)
	if len(backups) == 0 {
		return ""
	}
	if len(backups) > 1 {
		t.Errorf("%d backups made", len(backups))
	}
	dir := t.TempDir()
	if err := app.RestoreBackup(backups[0].Path, dir, t.TempDir(), m.identity); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "config"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The save has to finish before the archive reads the file.
func TestEdge_BackupArchivesTheAnswer(t *testing.T) {
	for _, tc := range []struct {
		answer string
		edited bool
	}{{"y", true}, {"n", false}} {
		s, m := edgeEdited(t)
		m = edgePress(t, edgeGo(m, ScreenBackup), "a", tc.answer)
		got := s.backedUp(t, m)
		if got == "" || strings.Contains(got, "Host added") != tc.edited {
			t.Errorf("%s: the backup holds %q", tc.answer, got)
		}
	}
}

// The file changed on disk, and the save that a backup asked for finds out.
func TestEdge_BackupOverAChangedFile(t *testing.T) {
	const theirs = "Host theirs\n    User them\n"
	for _, tc := range []struct {
		answer   string
		onDisk   string
		backedUp bool
	}{
		{"y", "Host added", true},
		{"n", "Host theirs", true},
		{"esc", "Host theirs", false},
	} {
		s, m := edgeEdited(t)
		if err := os.WriteFile(s.path, []byte(theirs), 0o600); err != nil {
			t.Fatal(err)
		}
		m = edgePress(t, edgeGo(m, ScreenBackup), "a", "y")
		if m.confirm == nil {
			t.Fatalf("%s: a changed file is written over without a question; message %q", tc.answer, m.status.text)
		}
		if got := s.file(t); got != theirs {
			t.Errorf("%s: written before the answer", tc.answer)
		}
		edgeAssertFrame(t, m, 80, 24, tc.answer)
		for _, want := range []string{"changed on disk", "overwrite", "keep the file", "esc cancel"} {
			if !strings.Contains(edgeText(m), want) {
				t.Errorf("%s: %q is not shown", tc.answer, want)
			}
		}
		m = edgePress(t, m, tc.answer)
		if got := s.file(t); !strings.Contains(got, tc.onDisk) {
			t.Errorf("%s: the file holds %q", tc.answer, got)
		}
		kept := tc.onDisk == "Host theirs"
		if m.cfg.Modified != kept {
			t.Errorf("%s: unsaved edits %v", tc.answer, m.cfg.Modified)
		}
		got := s.backedUp(t, m)
		if (got != "") != tc.backedUp || (tc.backedUp && !strings.Contains(got, tc.onDisk)) {
			t.Errorf("%s: the backup holds %q", tc.answer, got)
		}
		if kept {
			m = edgePress(t, edgeGo(m, ScreenConfig), "tab", "shift+tab")
			if !strings.Contains(string(config.Serialize(m.cfg)), "Host added") {
				t.Errorf("%s: the edits are gone after a rescan", tc.answer)
			}
		}
	}
}

func TestEdge_FailedSave(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a directory mode cannot stop the write here")
	}
	for _, fromBackup := range []bool{false, true} {
		s, m := edgeEdited(t)
		if err := os.Chmod(s.w.sshDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(s.w.sshDir, 0o700) })
		if fromBackup {
			m = edgePress(t, edgeGo(m, ScreenBackup), "a", "y")
		} else {
			m = edgePress(t, m, "s", "y")
		}
		if m.status.level != statusError || !strings.Contains(m.status.text, "config not saved") {
			t.Errorf("from backup %v: message %q", fromBackup, m.status.text)
		}
		if !m.cfg.Modified || s.file(t) != s.disk {
			t.Errorf("from backup %v: unsaved %v, file %q", fromBackup, m.cfg.Modified, s.file(t))
		}
		if len(app.ListBackups(s.w.vaultDir)) != 0 {
			t.Error("a backup was made although the save failed")
		}
		edgeAssertFrame(t, m, 80, 24, "failed save")
	}
}
