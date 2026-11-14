package keys

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
)

// writeKeyPair installs a private key at privPath (0600) and, when pub is
// non-nil, its public half at pubPath (0644).
//
// Without overwrite it fails with an os.ErrExist error if either file is
// already there, symlinks included, and removes whatever it created. With
// overwrite both files are staged under temporary names and renamed into place,
// so a failure leaves the existing pair untouched; a symlink at either path is
// refused rather than written through.
func writeKeyPair(privPath string, priv []byte, pubPath string, pub []byte, overwrite bool) error {
	if !overwrite {
		if err := createExclusive(privPath, priv, 0600); err != nil {
			return err
		}
		if pub != nil {
			if err := createExclusive(pubPath, pub, 0644); err != nil {
				_ = os.Remove(privPath)
				return err
			}
		}
		return nil
	}

	if err := refuseSymlink(privPath); err != nil {
		return err
	}
	tmpPriv, err := stageFile(privPath, priv, 0600)
	if err != nil {
		return err
	}
	if pub == nil {
		return installStaged(tmpPriv, privPath)
	}

	if err := refuseSymlink(pubPath); err != nil {
		_ = os.Remove(tmpPriv)
		return err
	}
	tmpPub, err := stageFile(pubPath, pub, 0644)
	if err != nil {
		_ = os.Remove(tmpPriv)
		return err
	}
	old, err := setAside(privPath)
	if err != nil {
		_ = os.Remove(tmpPriv)
		_ = os.Remove(tmpPub)
		return err
	}
	if err := installStaged(tmpPriv, privPath); err != nil {
		_ = os.Remove(tmpPub)
		putBack(old, privPath)
		return err
	}
	if err := installStaged(tmpPub, pubPath); err != nil {
		putBack(old, privPath)
		return err
	}
	if old != "" {
		_ = os.Remove(old)
	}
	return fsutil.SyncDir(filepath.Dir(privPath))
}

// setAside moves an existing file at path to a temporary name next to it and
// returns that name, or "" when there is no file.
func setAside(path string) (string, error) {
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	_ = f.Close()
	if err := os.Rename(path, name); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

// putBack undoes setAside: the file set aside returns to path, or path is
// removed when nothing was there before.
func putBack(old, path string) {
	if old == "" {
		_ = os.Remove(path)
		return
	}
	_ = os.Rename(old, path)
}

func refuseSymlink(path string) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink", ErrCreateFailed, path)
	}
	return nil
}

// createExclusive writes a new file and removes it again if the write fails.
// O_EXCL makes an existing file or symlink an error instead of a target.
func createExclusive(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if err := writeSyncClose(f, data); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// stageFile writes data to a temporary file next to path and returns its name.
func stageFile(path string, data []byte, perm os.FileMode) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	if err := writeSyncClose(f, data); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

func installStaged(tmp, path string) error {
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeSyncClose(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
