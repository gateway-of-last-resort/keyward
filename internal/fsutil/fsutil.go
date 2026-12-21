// Package fsutil holds the durable file-write helpers shared by the packages
// that write user files.
package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// WriteAtomic durably replaces path with data: temp file in the same directory,
// fsync, chmod, rename, directory fsync. On error path is left untouched. A
// symlinked path is written through to its target, so the link survives.
func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	path, err := ResolveSymlink(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)

	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	// chmod before the rename, so the file never sits at its final path with
	// the temp file's mode.
	if err := os.Chmod(tmpPath, perm); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return SyncDir(dir)
}

// ResolveSymlink returns the file a symlinked path points to, or path itself.
// A rename replaces whatever sits at its destination, so writing to a link's
// own path would swap a dotfiles-managed symlink for a regular file.
func ResolveSymlink(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	return filepath.EvalSymlinks(path)
}

// SyncDir fsyncs a directory so a rename or create within it survives a crash.
// Windows has no directory fsync (Open+Sync returns "Access is denied"), so it
// is skipped there.
func SyncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// ReserveName creates an empty placeholder at dir/stem+ext, or at stem_01+ext,
// stem_02+ext, ... when that is taken, and returns its path. The "_NN" suffix
// sorts after the bare name, so name order stays chronological for
// timestamp stems.
func ReserveName(dir, stem, ext string) (string, error) {
	for i := 0; i < 100; i++ {
		name := stem + ext
		if i > 0 {
			name = fmt.Sprintf("%s_%02d%s", stem, i, ext)
		}
		path := filepath.Join(dir, name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		return path, f.Close()
	}
	return "", fmt.Errorf("no free name for %s%s in %s", stem, ext, dir)
}

// SetAsideSuffix marks a file that restores up to 1.1.0 moved out of the way.
const SetAsideSuffix = ".pre-restore"

// IsLeftover reports whether a file name is a working file an interrupted
// write, key rotation or restore can leave behind. Such a file may hold key
// material, but it is not a key the user has and does not belong in a backup.
func IsLeftover(name string) bool {
	base := strings.TrimSuffix(name, ".pub")
	return strings.HasPrefix(name, ".tmp-") ||
		strings.HasSuffix(base, ".rotate-tmp") ||
		strings.HasSuffix(base, SetAsideSuffix)
}
