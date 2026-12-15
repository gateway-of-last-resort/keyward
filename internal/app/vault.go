package app

import (
	"errors"
	"sync"

	"filippo.io/age"

	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

// Vault is an unlocked vault: the identity that decrypts it and the metadata
// it holds.
type Vault struct {
	Identity age.Identity
	Store    storage.Store
	// SetAside names a damaged metadata file moved out of the way at unlock,
	// so the vault opened with empty metadata; "" when nothing was moved.
	SetAside string
}

// VaultExists reports whether a master key is at masterKeyPath, i.e. whether
// keyward starts on unlock rather than on first-run setup.
func VaultExists(masterKeyPath string) bool { return crypto.MasterKeyExists(masterKeyPath) }

// InitVault creates the vault directory and a master key sealed with password.
func InitVault(vaultDir, masterKeyPath, password string) (Vault, error) {
	if err := storage.Init(vaultDir); err != nil {
		return Vault{}, err
	}
	id, err := crypto.InitMasterKey(masterKeyPath, password)
	if err != nil {
		return Vault{}, err
	}
	return openStore(vaultDir, id)
}

// UnlockVault opens the master key with password and loads the metadata.
func UnlockVault(vaultDir, masterKeyPath, password string) (Vault, error) {
	id, err := crypto.LoadMasterKey(masterKeyPath, password)
	if err != nil {
		return Vault{}, err
	}
	return openStore(vaultDir, id)
}

func openStore(vaultDir string, id age.Identity) (Vault, error) {
	s, setAside, err := storage.LoadOrSetAside(vaultDir, id)
	if err != nil {
		return Vault{}, err
	}
	return Vault{Identity: id, Store: s, SetAside: setAside}, nil
}

// ReloadStore reads the metadata again, after a restore replaced it on disk.
func ReloadStore(vaultDir string, id age.Identity) (storage.Store, error) {
	return storage.Load(vaultDir, id)
}

// ChangePassword re-seals the master key with a new password. A wrong current
// password is blamed on that field.
func ChangePassword(masterKeyPath, current, next string) error {
	err := crypto.ChangeMasterKeyPassword(masterKeyPath, current, next)
	switch {
	case errors.Is(err, crypto.ErrWrongPassword):
		return onField(FieldCurrentPassword, err)
	case errors.Is(err, crypto.ErrEmptyPassword):
		return onField(FieldNewPassword, err)
	}
	return err
}

// MetaSaver orders background metadata saves. Each save runs on its own
// goroutine, so a later snapshot can reach the disk first; a save whose
// snapshot is older than the last one written is dropped. The zero value is
// ready to use, and a nil *MetaSaver saves without ordering.
type MetaSaver struct {
	mu      sync.Mutex
	gen     uint64
	written uint64
}

// Save copies s now and returns the write to run in the background. The copy
// is what lands on disk, so the caller may keep changing s meanwhile.
func (ms *MetaSaver) Save(s *storage.Store, vaultDir string, id age.Identity) func() error {
	snapshot := *s
	snapshot.Keys = make(map[string]storage.KeyMetadata, len(s.Keys))
	for k, v := range s.Keys {
		snapshot.Keys[k] = v
	}
	var gen uint64
	if ms != nil {
		ms.mu.Lock()
		ms.gen++
		gen = ms.gen
		ms.mu.Unlock()
	}
	return func() error {
		if ms != nil {
			ms.mu.Lock()
			defer ms.mu.Unlock()
			if gen < ms.written {
				return nil
			}
		}
		if err := storage.Save(&snapshot, vaultDir, id); err != nil {
			return err
		}
		if ms != nil {
			ms.written = gen
		}
		return nil
	}
}
