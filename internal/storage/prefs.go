package storage

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
)

const prefsFile = "prefs.json"

// Prefs holds user preferences persisted across sessions.
type Prefs struct {
	SSHDir string `json:"ssh_dir,omitempty"`
	// Theme names the TUI colour theme; empty means the default.
	Theme string `json:"theme,omitempty"`
}

// LoadPrefs reads preferences from vaultDir. Returns zero Prefs if the file
// doesn't exist or cannot be parsed.
func LoadPrefs(vaultDir string) Prefs {
	data, err := os.ReadFile(filepath.Join(vaultDir, prefsFile))
	if err != nil {
		return Prefs{}
	}
	var p Prefs
	if err := json.Unmarshal(data, &p); err != nil {
		return Prefs{}
	}
	return p
}

// SavePrefs writes preferences to vaultDir atomically and durably.
func SavePrefs(vaultDir string, p Prefs) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(filepath.Join(vaultDir, prefsFile), data, 0600)
}
