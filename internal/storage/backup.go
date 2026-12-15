package storage

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

// BackupResult reports the outcome of a successful CreateBackup.
//   - Path is the written archive.
//   - Skipped lists ~/.ssh entries left OUT of the archive because they could
//     not be read or are over the per-file size limit; the backup still
//     succeeded for everything else, so callers should surface this rather
//     than let the user assume full coverage.
//   - PruneErr is a non-fatal error from removing old backups after the write.
type BackupResult struct {
	Path     string
	Skipped  []string
	PruneErr error
}

func CreateBackup(sshDir, vaultDir string, identity age.Identity) (BackupResult, error) {
	type archiveEntry struct {
		path    string
		tarName string
	}

	if fi, err := os.Stat(sshDir); err != nil {
		return BackupResult{}, fmt.Errorf("%w: %w", ErrBackupFailed, err)
	} else if !fi.IsDir() {
		return BackupResult{}, fmt.Errorf("%w: %s is not a directory", ErrBackupFailed, sshDir)
	}

	// WalkDir does not descend into a root that is a symlink, and dotfile
	// managers often make ~/.ssh one.
	root, err := filepath.EvalSymlinks(sshDir)
	if err != nil {
		return BackupResult{}, fmt.Errorf("%w: %w", ErrBackupFailed, err)
	}

	var files []archiveEntry
	var skipped []string
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if path == root {
			return err
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		tarName := filepath.ToSlash(rel)
		if err != nil {
			skipped = append(skipped, tarName)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		topLevel := !strings.Contains(tarName, "/")

		switch {
		case d.IsDir():
			// A top-level .keyward would collide with the prefix restore uses
			// for vault files.
			if topLevel && tarName == defaultDir {
				skipped = append(skipped, tarName)
				return fs.SkipDir
			}
			return nil
		case d.Type()&fs.ModeSymlink != 0:
			// A link to a file is archived by content; a link to a directory is
			// not followed, so a loop can't recurse forever.
			if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
				skipped = append(skipped, tarName)
				return nil
			}
		case !d.Type().IsRegular():
			// Sockets (ControlMaster) and FIFOs carry no data, and reading a
			// FIFO would block the backup.
			return nil
		}
		if topLevel && (tarName == "known_hosts" || tarName == "authorized_keys") {
			return nil
		}
		if fsutil.IsLeftover(d.Name()) {
			return nil
		}
		files = append(files, archiveEntry{path: path, tarName: tarName})
		return nil
	})
	if walkErr != nil {
		return BackupResult{}, fmt.Errorf("%w: %w", ErrBackupFailed, walkErr)
	}

	metaPath := filepath.Join(vaultDir, metadataFile)
	files = append(files, archiveEntry{
		path:    metaPath,
		tarName: defaultDir + "/" + metadataFile,
	})

	tarBuffer := new(bytes.Buffer)
	tarWriter := tar.NewWriter(tarBuffer)

	for _, f := range files {
		data, stat, err := readForBackup(f.path, f.path == metaPath)
		if errors.Is(err, os.ErrNotExist) && f.path == metaPath {
			continue
		}
		if err != nil {
			skipped = append(skipped, f.tarName)
			continue
		}

		header := &tar.Header{
			Name:    f.tarName,
			Mode:    int64(stat.Mode().Perm()),
			Size:    int64(len(data)),
			ModTime: stat.ModTime(),
		}

		if err := tarWriter.WriteHeader(header); err != nil {
			return BackupResult{}, fmt.Errorf("%w: %w", ErrBackupFailed, err)
		}
		if _, err := tarWriter.Write(data); err != nil {
			return BackupResult{}, fmt.Errorf("%w: %w", ErrBackupFailed, err)
		}
	}

	if err := tarWriter.Close(); err != nil {
		return BackupResult{}, fmt.Errorf("%w: %w", ErrBackupFailed, err)
	}

	x25519Identity, ok := identity.(*age.X25519Identity)
	if !ok {
		return BackupResult{}, ErrInvalidIdentity
	}

	plaintext := tarBuffer.Bytes()
	defer crypto.ZeroBytes(plaintext)

	ciphertext, err := crypto.Encrypt(plaintext, x25519Identity.Recipient())
	if err != nil {
		return BackupResult{}, fmt.Errorf("%w: %w", ErrBackupFailed, err)
	}
	// RestoreBackup refuses a larger archive, so writing one would only look
	// like a backup.
	if len(ciphertext) > maxBackupSize {
		return BackupResult{}, fmt.Errorf("%w: archive is %d MiB, over the %d MiB limit",
			ErrBackupFailed, len(ciphertext)>>20, maxBackupSize>>20)
	}

	backupPath := filepath.Join(vaultDir, backupDir)
	if err := os.MkdirAll(backupPath, 0700); err != nil {
		return BackupResult{}, fmt.Errorf("%w: %w", ErrBackupFailed, err)
	}

	finalPath, err := fsutil.ReserveName(backupPath, time.Now().Format("2006-01-02_15-04-05"), ".tar.age")
	if err != nil {
		return BackupResult{}, fmt.Errorf("%w: %w", ErrBackupFailed, err)
	}
	if err := fsutil.WriteAtomic(finalPath, ciphertext, 0600); err != nil {
		_ = os.Remove(finalPath)
		return BackupResult{}, fmt.Errorf("%w: %w", ErrBackupFailed, err)
	}

	// The archive is durably written; pruning old copies is best-effort and its
	// failure must not fail the backup, but it is reported so it isn't lost.
	pruneErr := pruneBackups(backupPath, maxBackups)

	return BackupResult{Path: finalPath, Skipped: skipped, PruneErr: pruneErr}, nil
}

// readForBackup reads a file and its mode for archiving. The metadata file is
// read under metaMu so a concurrent Save can't leave it momentarily absent.
func readForBackup(path string, isMeta bool) ([]byte, os.FileInfo, error) {
	if isMeta {
		metaMu.Lock()
		defer metaMu.Unlock()
	}
	stat, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	// RestoreBackup refuses a larger entry, which would fail the whole restore.
	if stat.Size() > maxRestoreFileSize {
		return nil, nil, fmt.Errorf("%s is over %d MiB", path, maxRestoreFileSize>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return data, stat, nil
}

const maxBackups = 5

const (
	// maxBackupSize caps the encrypted archive we buffer into memory on restore.
	maxBackupSize = 128 << 20 // 128 MiB
	// maxRestoreFileSize caps any single file extracted from a backup, so a
	// crafted or corrupt archive can't exhaust memory (local self-DoS).
	maxRestoreFileSize = 64 << 20 // 64 MiB
)

// IsBackupFile reports whether a directory entry is a backup archive. An
// empty .tar.age is the name a backup reserved before a crash cut it short:
// it holds nothing, so it must neither be offered nor push a real backup
// out of the kept few.
func IsBackupFile(e os.DirEntry) bool {
	if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.age") {
		return false
	}
	info, err := e.Info()
	return err == nil && info.Size() > 0
}

// pruneBackups removes the oldest .tar.age files in dir, keeping at most max.
// It returns any os.Remove failures joined together rather than swallowing them,
// so the caller can report that stale backups still linger.
func pruneBackups(dir string, max int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var files []string
	for _, e := range entries {
		if IsBackupFile(e) {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	// entries are sorted by name (timestamp prefix), so oldest are first
	var errs []error
	for len(files) > max {
		if err := os.Remove(files[0]); err != nil {
			errs = append(errs, err)
		}
		files = files[1:]
	}
	return errors.Join(errs...)
}

func RestoreBackup(backupPath, sshDir, vaultDir string, identity age.Identity) error {

	if fi, err := os.Stat(backupPath); err != nil {
		return ErrBackupNotFound
	} else if fi.Size() > maxBackupSize {
		return fmt.Errorf("%w: archive is over the %d MiB limit", ErrRestoreFailed, maxBackupSize>>20)
	}

	data, err := os.ReadFile(backupPath)
	if err != nil {
		return ErrBackupNotFound
	}
	plaintext, err := crypto.Decrypt(data, identity)
	var otherKey *age.NoIdentityMatchError
	switch {
	case errors.As(err, &otherKey):
		return fmt.Errorf("%w: %w: the archive was made with another master key", ErrRestoreFailed, crypto.ErrDecryptFailed)
	case err != nil:
		return fmt.Errorf("%w: %w: the archive is damaged or not a keyward backup", ErrRestoreFailed, crypto.ErrDecryptFailed)
	}
	defer crypto.ZeroBytes(plaintext)

	// Restore can overwrite metadata.age; hold metaMu so it never interleaves
	// with a background Save of the in-memory store.
	metaMu.Lock()
	defer metaMu.Unlock()

	tarReader := tar.NewReader(bytes.NewReader(plaintext))

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRestoreFailed, err)
		}

		// Keyward only ever archives regular files. A directory or link entry
		// would otherwise be written out as an empty file over the real one.
		if header.Typeflag != tar.TypeReg {
			continue
		}
		if header.Size < 0 || header.Size > maxRestoreFileSize {
			return fmt.Errorf("%w: %s is over the %d MiB per-file limit", ErrRestoreFailed, header.Name, maxRestoreFileSize>>20)
		}
		fileData, err := io.ReadAll(io.LimitReader(tarReader, maxRestoreFileSize+1))
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRestoreFailed, err)
		}
		if int64(len(fileData)) > maxRestoreFileSize {
			return fmt.Errorf("%w: %s is over the %d MiB per-file limit", ErrRestoreFailed, header.Name, maxRestoreFileSize>>20)
		}

		name := filepath.ToSlash(header.Name)

		var base, rel string
		if strings.HasPrefix(name, defaultDir+"/") {
			base, rel = vaultDir, name[len(defaultDir)+1:]
			// The only vault file a backup carries; master.key or prefs.json
			// under this prefix could only come from a crafted archive.
			if rel != metadataFile {
				continue
			}
		} else {
			base, rel = sshDir, name
			// An older backup may carry one; restoring it would collide with
			// the .pre-restore copies made below.
			if fsutil.IsLeftover(path.Base(name)) {
				continue
			}
		}
		targetPath := filepath.Join(base, filepath.FromSlash(rel))

		// Containment guard: filepath.Join resolves ".." components, so if the
		// result escapes base it's a path-traversal attempt; skip it. An entry
		// that resolves to base itself ("." or ".keyward/") is skipped too: it
		// would move the whole ~/.ssh or vault directory aside and put a file there.
		cleanBase := filepath.Clean(base)
		if !strings.HasPrefix(targetPath, cleanBase+string(os.PathSeparator)) {
			continue
		}

		// A symlinked target (dotfiles managers link ~/.ssh/config) is restored
		// into the file it points to, so the link survives. A dangling link has
		// nothing to keep and is replaced.
		if resolved, err := fsutil.ResolveSymlink(targetPath); err == nil {
			targetPath = resolved
		} else {
			_ = os.Remove(targetPath)
		}
		// A directory now stands where the archive has a file: moving it aside
		// would break the entries under it, so the directory wins.
		if fi, err := os.Stat(targetPath); err == nil && fi.IsDir() {
			continue
		}

		moved := false
		if _, statErr := os.Stat(targetPath); !errors.Is(statErr, os.ErrNotExist) {
			if err := os.Rename(targetPath, targetPath+".pre-restore"); err != nil {
				return errors.Join(ErrRestoreFailed, err)
			}
			moved = true
		}

		// rollback puts the pre-existing file back if we moved one aside. Its own
		// failure is joined into the returned error so the user learns the target
		// is now in an inconsistent state instead of it being silently swallowed.
		rollback := func() error {
			if !moved {
				return nil
			}
			return os.Rename(targetPath+".pre-restore", targetPath)
		}

		if err := os.MkdirAll(filepath.Dir(targetPath), 0700); err != nil {
			return errors.Join(ErrRestoreFailed, err, rollback())
		}

		// Clamp; never trust the archive's mode bits (a restored private key must
		// not land at 0777). A public half keeps the read bits it was archived
		// with: 0644 is its normal mode, and restoring it at 0600 narrows the
		// file behind the user's back.
		mask := os.FileMode(0600)
		if strings.HasSuffix(name, ".pub") {
			mask = 0644
		}
		if err := fsutil.WriteAtomic(targetPath, fileData, os.FileMode(header.Mode).Perm()&mask); err != nil {
			return errors.Join(ErrRestoreFailed, err, rollback())
		}

		if moved {
			_ = os.Remove(targetPath + ".pre-restore")
		}
		// The audit ages keys by mtime; a restore must not make them look new.
		if !header.ModTime.IsZero() {
			_ = os.Chtimes(targetPath, header.ModTime, header.ModTime)
		}
	}

	return nil
}
