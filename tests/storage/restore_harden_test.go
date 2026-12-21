package storage_test

import (
	"archive/tar"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

type tarEntry struct {
	name     string
	mode     int64
	data     []byte
	typeflag byte // zero means tar.TypeReg
	linkname string
}

// writeBackupArchive builds a tar of entries, encrypts it to id, and writes it
// to path (used to craft hostile archives CreateBackup would never produce).
func writeBackupArchive(t *testing.T, path string, id *age.X25519Identity, entries []tarEntry) {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		typeflag := e.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		size := int64(len(e.data))
		if typeflag != tar.TypeReg {
			size = 0
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Size:     size,
			Typeflag: typeflag,
			Linkname: e.linkname,
		}); err != nil {
			t.Fatal(err)
		}
		if size > 0 {
			if _, err := tw.Write(e.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	ct, err := crypto.Encrypt(buf.Bytes(), id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, ct, 0600); err != nil {
		t.Fatal(err)
	}
}

// TestRestore_ClampPerFileKind pins which bits survive a restore: a public half
// keeps the read bits it was archived with (0644 used to be narrowed to 0600 by
// the blanket clamp), while everything else stays owner-only. Archive modes are
// still never trusted, so a hostile 0777 is clamped either way.
func TestRestore_ClampPerFileKind(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are synthetic on Windows")
	}

	tests := []struct {
		name     string
		archived int64
		want     os.FileMode
	}{
		{name: "id_rsa.pub", archived: 0644, want: 0644},
		{name: "id_rsa.pub", archived: 0600, want: 0600},
		{name: "id_rsa.pub", archived: 0777, want: 0644},
		{name: "id_rsa", archived: 0644, want: 0600},
		{name: "config", archived: 0644, want: 0600},
	}

	for _, tt := range tests {
		t.Run(tt.name+"/"+strconv.FormatInt(tt.archived, 8), func(t *testing.T) {
			root := t.TempDir()
			sshDir := filepath.Join(root, "ssh")
			vaultDir := filepath.Join(root, "vault")
			if err := os.MkdirAll(sshDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := storage.Init(vaultDir); err != nil {
				t.Fatal(err)
			}

			id := newIdentity(t)
			backup := filepath.Join(root, "backup.tar.age")
			writeBackupArchive(t, backup, id, []tarEntry{
				{name: tt.name, mode: tt.archived, data: []byte("DATA")},
			})

			if err := storage.RestoreBackup(backup, sshDir, vaultDir, id); err != nil {
				t.Fatalf("RestoreBackup: %v", err)
			}

			info, err := os.Stat(filepath.Join(sshDir, tt.name))
			if err != nil {
				t.Fatalf("restored file missing: %v", err)
			}
			if info.Mode().Perm() != tt.want {
				t.Errorf("perm = %04o, want %04o", info.Mode().Perm(), tt.want)
			}
		})
	}
}

func TestRestore_ClampsPermissionsAndBlocksTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are synthetic on Windows")
	}
	root := t.TempDir()
	sshDir := filepath.Join(root, "ssh")
	vaultDir := filepath.Join(root, "vault")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := storage.Init(vaultDir); err != nil {
		t.Fatal(err)
	}

	id := newIdentity(t)
	backup := filepath.Join(root, "hostile.tar.age")
	writeBackupArchive(t, backup, id, []tarEntry{
		{name: "id_rsa", mode: 0777, data: []byte("PRIVATE")},  // world-writable
		{name: "../escape", mode: 0644, data: []byte("pwned")}, // path traversal
	})

	if err := storage.RestoreBackup(backup, sshDir, vaultDir, id); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}

	// The restored key must be clamped to at most 0600, never 0777.
	info, err := os.Stat(filepath.Join(sshDir, "id_rsa"))
	if err != nil {
		t.Fatalf("restored key missing: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("restored key perm = %04o, want 0600", info.Mode().Perm())
	}

	// The traversal entry must not have escaped sshDir.
	if _, err := os.Stat(filepath.Join(root, "escape")); !os.IsNotExist(err) {
		t.Errorf("path traversal wrote outside base; stat err = %v", err)
	}
}

// Keyward only archives regular files under ~/.ssh and the vault. A crafted or
// corrupt archive must not turn a link or directory entry into an empty file
// over a real one, nor replace ~/.ssh or the vault directory itself ("." and ".keyward/.").
func TestRestore_SkipsNonRegularAndBaseEntries(t *testing.T) {
	sshDir, vaultDir := t.TempDir(), t.TempDir()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfg, []byte("Host keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	archive := filepath.Join(t.TempDir(), "b.tar.age")
	writeBackupArchive(t, archive, id, []tarEntry{
		{name: "config", mode: 0o777, typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
		{name: "subdir", mode: 0o755, typeflag: tar.TypeDir},
		{name: ".", mode: 0o600, data: []byte("x")},
		{name: ".keyward/.", mode: 0o600, data: []byte("x")},
		{name: "restored", mode: 0o600, data: []byte("ok")},
	})

	if err := storage.RestoreBackup(archive, sshDir, vaultDir, id); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}

	for _, dir := range []string{sshDir, vaultDir} {
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			t.Fatalf("%s is no longer a directory (err %v)", dir, err)
		}
	}
	if got, _ := os.ReadFile(cfg); string(got) != "Host keep\n" {
		t.Errorf("config overwritten by a symlink entry: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(sshDir, "subdir")); err == nil {
		t.Error("directory entry was restored as a file")
	}
	if got, _ := os.ReadFile(filepath.Join(sshDir, "restored")); string(got) != "ok" {
		t.Errorf("regular entry not restored: %q", got)
	}
}

// A backup carries exactly one vault file. A crafted archive must not be able to
// plant a master key or preferences through the vault prefix.
func TestRestore_OnlyMetadataIntoVault(t *testing.T) {
	sshDir, vaultDir := t.TempDir(), t.TempDir()
	id := newIdentity(t)
	masterKey := filepath.Join(vaultDir, "master.key")
	if err := os.WriteFile(masterKey, []byte("REAL"), 0600); err != nil {
		t.Fatal(err)
	}

	archive := filepath.Join(t.TempDir(), "b.tar.age")
	writeBackupArchive(t, archive, id, []tarEntry{
		{name: ".keyward/master.key", mode: 0600, data: []byte("PLANTED")},
		{name: ".keyward/prefs.json", mode: 0600, data: []byte(`{"ssh_dir":"/tmp/evil"}`)},
		{name: ".keyward/backups/x.tar.age", mode: 0600, data: []byte("x")},
		{name: ".keyward/metadata.age", mode: 0600, data: []byte("META")},
	})

	if err := storage.RestoreBackup(archive, sshDir, vaultDir, id); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}

	if got, _ := os.ReadFile(masterKey); string(got) != "REAL" {
		t.Errorf("master.key = %q, want it untouched", got)
	}
	for _, name := range []string{"prefs.json", filepath.Join("backups", "x.tar.age")} {
		if _, err := os.Lstat(filepath.Join(vaultDir, name)); err == nil {
			t.Errorf("%s was restored into the vault", name)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(vaultDir, "metadata.age")); string(got) != "META" {
		t.Errorf("metadata.age = %q, want META", got)
	}
}

// Dotfiles managers symlink ~/.ssh/config into a repository. A restore must
// update the linked file and leave the link in place, as a config save does.
func TestRestore_WritesThroughSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs elevated rights on Windows")
	}
	root := t.TempDir()
	sshDir := filepath.Join(root, "ssh")
	dotfiles := filepath.Join(root, "dotfiles")
	for _, d := range []string{sshDir, dotfiles} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(dotfiles, "ssh_config")
	if err := os.WriteFile(target, []byte("Host old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(sshDir, "config")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(sshDir, "id_gone")
	if err := os.Symlink(filepath.Join(root, "missing"), dangling); err != nil {
		t.Fatal(err)
	}

	id := newIdentity(t)
	archive := filepath.Join(root, "b.tar.age")
	writeBackupArchive(t, archive, id, []tarEntry{
		{name: "config", mode: 0600, data: []byte("Host new\n")},
		{name: "id_gone", mode: 0600, data: []byte("KEY")},
	})

	if err := storage.RestoreBackup(archive, sshDir, t.TempDir(), id); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}

	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("config is no longer a symlink (err %v)", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "Host new\n" {
		t.Errorf("link target = %q, want the restored content", got)
	}
	if fi, err := os.Lstat(dangling); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("dangling link was not replaced by the restored file (err %v)", err)
	}
}

// A directory, or a link to one, where the archive has a file is left alone:
// replacing it used to break every later entry under it halfway through.
func TestRestore_KeepsADirectoryWhereTheArchiveHasAFile(t *testing.T) {
	root := t.TempDir()
	sshDir := filepath.Join(root, "ssh")
	elsewhere := filepath.Join(root, "elsewhere")
	for _, d := range []string{filepath.Join(sshDir, "ddir"), elsewhere} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	entries := []tarEntry{
		{name: "ddir", mode: 0o600, data: []byte("file")},
		{name: "ddir/x", mode: 0o600, data: []byte("x")},
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(elsewhere, filepath.Join(sshDir, "ldir")); err != nil {
			t.Fatal(err)
		}
		entries = append(entries,
			tarEntry{name: "ldir", mode: 0o600, data: []byte("file")},
			tarEntry{name: "ldir/y", mode: 0o600, data: []byte("y")},
		)
	}

	id := newIdentity(t)
	archive := filepath.Join(root, "b.tar.age")
	writeBackupArchive(t, archive, id, entries)
	if err := storage.RestoreBackup(archive, sshDir, t.TempDir(), id); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}

	if got, _ := os.ReadFile(filepath.Join(sshDir, "ddir", "x")); string(got) != "x" {
		t.Errorf("ddir/x = %q, want the restored content", got)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(elsewhere); err != nil || !fi.IsDir() {
			t.Fatalf("the linked directory was replaced (err %v)", err)
		}
		if got, _ := os.ReadFile(filepath.Join(elsewhere, "y")); string(got) != "y" {
			t.Errorf("ldir/y = %q, want the restored content", got)
		}
	}
}

// The audit ages keys by modification time, so a restored key must keep the
// time it was archived with.
func TestRestore_KeepsModTime(t *testing.T) {
	sshDir, vaultDir := t.TempDir(), t.TempDir()
	id := newIdentity(t)
	key := filepath.Join(sshDir, "id_ed25519")
	if err := os.WriteFile(key, []byte("KEY"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * 365 * 24 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(key, old, old); err != nil {
		t.Fatal(err)
	}

	res, err := storage.CreateBackup(sshDir, vaultDir, id)
	if err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}
	restoreSSH := t.TempDir()
	if err := storage.RestoreBackup(res.Path, restoreSSH, t.TempDir(), id); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}

	info, err := os.Stat(filepath.Join(restoreSSH, "id_ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(old) {
		t.Errorf("mtime = %v, want %v", info.ModTime(), old)
	}
}

func TestBackup_SSHDirIsASymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs elevated rights on Windows")
	}
	root := t.TempDir()
	target := filepath.Join(root, "dotfiles", "ssh")
	if err := os.MkdirAll(filepath.Join(target, "config.d"), 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"id_ed25519": "KEY", "config.d/work": "Host work\n"}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(target, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	sshDir := filepath.Join(root, "home", ".ssh")
	if err := os.MkdirAll(filepath.Dir(sshDir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, sshDir); err != nil {
		t.Fatal(err)
	}

	id := newIdentity(t)
	res, err := storage.CreateBackup(sshDir, t.TempDir(), id)
	if err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}
	if len(res.Skipped) != 0 {
		t.Errorf("skipped %v", res.Skipped)
	}

	for name := range files {
		if err := os.Remove(filepath.Join(target, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := storage.RestoreBackup(res.Path, sshDir, t.TempDir(), id); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	if fi, err := os.Lstat(sshDir); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("%s is no longer a symlink (err %v)", sshDir, err)
	}
	for name, want := range files {
		if got, err := os.ReadFile(filepath.Join(target, name)); err != nil || string(got) != want {
			t.Errorf("%s = %q (err %v), want %q", name, got, err, want)
		}
	}
}

// A restore that dies halfway must not leave a key only under another name, so
// the file it replaces has to be there under its own name the whole time.
func TestRestore_ReplacedFileNeverGoesMissing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a rename over an open file can briefly fail a stat on Windows")
	}
	sshDir := t.TempDir()
	key := filepath.Join(sshDir, "id_ed25519")
	if err := os.WriteFile(key, []byte("CURRENT"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries := make([]tarEntry, 40)
	for i := range entries {
		entries[i] = tarEntry{name: "id_ed25519", mode: 0o600, data: []byte("RESTORED")}
	}
	id := newIdentity(t)
	archive := filepath.Join(t.TempDir(), "b.tar.age")
	writeBackupArchive(t, archive, id, entries)

	done := make(chan error, 1)
	go func() { done <- storage.RestoreBackup(archive, sshDir, t.TempDir(), id) }()
	missing := 0
	for running := true; running; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("RestoreBackup: %v", err)
			}
			running = false
		default:
			if _, err := os.Lstat(key); errors.Is(err, fs.ErrNotExist) {
				missing++
			}
		}
	}
	if missing > 0 {
		t.Errorf("the key was missing under its own name in %d checks during the restore", missing)
	}
	if got, _ := os.ReadFile(key); string(got) != "RESTORED" {
		t.Errorf("key = %q, want the restored content", got)
	}
}

// Windows refuses a rename over a read-only file, which is what mode 0400
// becomes there.
func TestRestore_ReplacesAReadOnlyFile(t *testing.T) {
	sshDir := t.TempDir()
	key := filepath.Join(sshDir, "id_ed25519")
	if err := os.WriteFile(key, []byte("CURRENT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0o400); err != nil {
		t.Fatal(err)
	}
	id := newIdentity(t)
	archive := filepath.Join(t.TempDir(), "b.tar.age")
	writeBackupArchive(t, archive, id, []tarEntry{{name: "id_ed25519", mode: 0o600, data: []byte("RESTORED")}})
	if err := storage.RestoreBackup(archive, sshDir, t.TempDir(), id); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	if got, _ := os.ReadFile(key); string(got) != "RESTORED" {
		t.Errorf("key = %q, want the restored content", got)
	}
}
