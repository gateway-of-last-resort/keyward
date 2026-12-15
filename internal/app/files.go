package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/knownhosts"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

// KnownHostsPath is the known_hosts file keyward shows for sshDir.
func KnownHostsPath(sshDir string) string { return filepath.Join(sshDir, "known_hosts") }

// LoadKnownHosts reads sshDir's known_hosts. A missing file reads as no
// entries.
func LoadKnownHosts(sshDir string) ([]knownhosts.Entry, error) {
	return knownhosts.Parse(KnownHostsPath(sshDir))
}

// ForgetHost removes entry e from the known_hosts file at path. When the file
// changed since it was read it removes nothing and returns
// knownhosts.ErrEntryChanged, so the caller re-reads it.
func ForgetHost(path string, e knownhosts.Entry) error {
	return knownhosts.Forget(path, e.LineNum, e.Raw)
}

// Backup is one backup archive in the vault.
type Backup struct {
	Path string
	Name string
	Time time.Time // when it was written (the file's modification time)
	Size int64
}

// BackupDir is where the vault keeps its backups.
func BackupDir(vaultDir string) string { return filepath.Join(vaultDir, "backups") }

// ListBackups returns the vault's backups, newest first.
func ListBackups(vaultDir string) []Backup {
	dir := BackupDir(vaultDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Backup
	for _, e := range slices.Backward(entries) {
		if !storage.IsBackupFile(e) {
			continue
		}
		b := Backup{Path: filepath.Join(dir, e.Name()), Name: e.Name()}
		if info, err := e.Info(); err == nil {
			b.Time, b.Size = info.ModTime(), info.Size()
		}
		out = append(out, b)
	}
	return out
}

// CreateBackup archives sshDir and the metadata into a new backup.
func CreateBackup(sshDir, vaultDir string, id age.Identity) (storage.BackupResult, error) {
	res, err := storage.CreateBackup(sshDir, vaultDir, id)
	if err != nil {
		return res, fmt.Errorf("backup failed: %w", err)
	}
	return res, nil
}

// RestoreBackup writes the files of the backup at path back into sshDir and
// the vault. The caller reloads everything afterwards, the metadata included.
func RestoreBackup(path, sshDir, vaultDir string, id age.Identity) error {
	if err := storage.RestoreBackup(path, sshDir, vaultDir, id); err != nil {
		return fmt.Errorf("restore failed: %w", err)
	}
	return nil
}

// errNotABackup guards DeleteBackup against a path outside the backup dir.
var errNotABackup = errors.New("not a backup in the vault")

// DeleteBackup removes the backup at path, which must be one ListBackups
// returns.
func DeleteBackup(vaultDir, path string) error {
	if filepath.Dir(filepath.Clean(path)) != filepath.Clean(BackupDir(vaultDir)) ||
		!strings.HasSuffix(path, ".tar.age") {
		return fmt.Errorf("%w: %s", errNotABackup, path)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("delete failed: %w", err)
	}
	return nil
}

// errNotLeftover guards RemoveLeftover against any other file.
var errNotLeftover = errors.New("not a leftover working file")

// RemoveLeftover deletes a working file an interrupted operation left directly
// in sshDir (see fsutil.IsLeftover); it refuses any other path.
func RemoveLeftover(sshDir, path string) error {
	if filepath.Dir(filepath.Clean(path)) != filepath.Clean(sshDir) || !fsutil.IsLeftover(filepath.Base(path)) {
		return fmt.Errorf("%w: %s", errNotLeftover, path)
	}
	return os.Remove(path)
}

// ResolveSSHDir turns what the user typed into the absolute directory keyward
// should use: ~ is expanded (the TUI has no shell to do it) and a relative path
// is made absolute, since the choice is saved and read back at the next start
// from wherever keyward is launched. Anything that is not a readable directory
// is blamed on the field.
func ResolveSSHDir(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", onField(FieldSSHDir, errors.New("SSH directory must not be empty"))
	}
	dir, err := AbsPath(input)
	if err != nil {
		return "", onField(FieldSSHDir, fmt.Errorf("cannot use directory: %w", err))
	}
	info, err := os.Stat(dir)
	if err != nil {
		return "", onField(FieldSSHDir, fmt.Errorf("cannot use directory: %w", err))
	}
	if !info.IsDir() {
		return "", onField(FieldSSHDir, fmt.Errorf("not a directory: %s", dir))
	}
	return dir, nil
}

// AbsPath expands a leading ~ and makes p absolute.
func AbsPath(p string) (string, error) {
	return filepath.Abs(keys.ExpandTilde(p))
}

// LoadPrefs reads the saved preferences; missing or unreadable prefs read as
// the defaults.
func LoadPrefs(vaultDir string) storage.Prefs { return storage.LoadPrefs(vaultDir) }

// UpdatePrefs changes the saved preferences with fn, keeping the fields fn
// does not touch.
func UpdatePrefs(vaultDir string, fn func(*storage.Prefs)) error {
	p := storage.LoadPrefs(vaultDir)
	fn(&p)
	return storage.SavePrefs(vaultDir, p)
}
