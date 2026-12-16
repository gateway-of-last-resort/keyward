package app

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
)

// CreateConfig writes an empty config in sshDir (creating the directory) and
// returns it parsed. It never replaces a file that is already there, even one
// it cannot read or one that appeared since the screen last looked: that is
// an error wrapping fs.ErrExist.
func CreateConfig(sshDir string) (*config.Config, error) {
	path := filepath.Join(sshDir, "config")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return nil, err
	}
	target, err := danglingTarget(path)
	if err != nil {
		return nil, err
	}
	// O_EXCL instead of fsutil.WriteAtomic: a rename would replace the file.
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := fsutil.SyncDir(filepath.Dir(target)); err != nil {
		return nil, err
	}
	c, err := config.ParseFile(path)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// danglingTarget follows path while it is a symlink to nothing (a config kept
// with dotfiles that are not there yet) and returns the file to create, so the
// link stays and its target appears. Anything else is path itself.
func danglingTarget(path string) (string, error) {
	for range 16 {
		fi, err := os.Lstat(path)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			return path, nil
		}
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			return path, nil
		}
		dest, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(dest) {
			dest = filepath.Join(filepath.Dir(path), dest)
		}
		path = dest
	}
	return "", fmt.Errorf("%s: too many symlinks", path)
}

// SaveConfig writes cfg, keeping a history copy in historyDir. Unless
// overwrite is set it refuses a file changed on disk since it was loaded
// (config.ErrChangedOnDisk); a save that worked but could not prune old
// history copies returns config.ErrPruneFailed.
func SaveConfig(cfg *config.Config, historyDir string, overwrite bool) error {
	if overwrite {
		return config.Overwrite(cfg, historyDir)
	}
	return config.Save(cfg, historyDir)
}

// StatCache answers the validator's file checks from memory, so validating on
// every key press does not stat every IdentityFile each time. Drop it (make a
// new one) whenever the files may have changed: after a reload.
type StatCache struct {
	mu sync.Mutex
	m  map[string]statResult
}

type statResult struct {
	info os.FileInfo
	err  error
}

// Stat is os.Stat, cached per path.
func (c *StatCache) Stat(path string) (os.FileInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.m[path]; ok {
		return r.info, r.err
	}
	info, err := os.Stat(path)
	if c.m == nil {
		c.m = map[string]statResult{}
	}
	c.m[path] = statResult{info, err}
	return info, err
}

// ValidateConfig is config.ValidateConfig with the file checks answered by
// cache; a nil cache stats the disk.
func ValidateConfig(cfg *config.Config, cache *StatCache) []config.ValidationResult {
	if cfg == nil {
		return nil
	}
	if cache == nil {
		return config.ValidateConfig(cfg)
	}
	return config.ValidateConfigStat(cfg, cache.Stat)
}
