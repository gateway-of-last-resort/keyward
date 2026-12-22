package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

// metaMu serializes every read-modify-write of metadata.age and its .bak. Save
// renames the live file aside before writing the new one, so an unserialized
// Load, Save or backup read can see the file missing or roll back a newer write.
var metaMu sync.Mutex

// Init creates the vault directory structure under dir with 0700 permissions.
func Init(dir string) error {
	dirs := []string{
		dir,
		filepath.Join(dir, backupDir),
		ConfigHistoryDir(dir),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0700); err != nil {
			return err
		}
		// MkdirAll leaves an already-existing directory's mode untouched, so a
		// vault created earlier under a lax umask (or by hand) could stay
		// group/world-readable. Force 0700: this is the one place vault dir
		// permissions are set.
		if err := os.Chmod(d, 0700); err != nil {
			return err
		}
	}

	return nil
}

// Load decrypts and deserialises the metadata store from dir.
// Returns an empty Store if no metadata file exists yet. If the primary file is
// missing OR present-but-corrupt (undecryptable / unparseable), it recovers from
// the .bak left by a mid-write crash and promotes it to the primary path.
func Load(dir string, identity age.Identity) (Store, error) {
	metaMu.Lock()
	defer metaMu.Unlock()

	metaPath := filepath.Join(dir, metadataFile)
	bakPath := metaPath + ".bak"

	s, err := readStore(metaPath, identity)
	if err == nil {
		return s, nil
	}

	// Primary is unusable. Fall back to the backup, whether the primary was
	// missing or corrupt. Only promote the backup if it actually loads.
	if bs, bakErr := readStore(bakPath, identity); bakErr == nil {
		if rnErr := os.Rename(bakPath, metaPath); rnErr != nil {
			return Store{}, fmt.Errorf("metadata recovery failed: %w", rnErr)
		}
		_ = fsutil.SyncDir(dir)
		return bs, nil
	}

	// No usable backup. A missing primary with no backup is a fresh, empty
	// vault; anything else surfaces the primary's error.
	if errors.Is(err, os.ErrNotExist) {
		return Store{Keys: make(map[string]KeyMetadata)}, nil
	}
	return Store{}, err
}

// LoadOrSetAside is Load for opening the vault. When metadata.age and its .bak
// both fail to decrypt or parse, the damaged file is renamed to
// metadata.age.damaged-<time> and an empty store is returned with that path,
// so the vault opens and the file is still there to recover from.
func LoadOrSetAside(dir string, identity age.Identity) (s Store, setAside string, err error) {
	s, err = Load(dir, identity)
	damaged := errors.Is(err, ErrCorrupted) || errors.Is(err, crypto.ErrDecryptFailed)
	if err == nil || !damaged {
		return s, "", err
	}
	metaMu.Lock()
	defer metaMu.Unlock()
	metaPath := filepath.Join(dir, metadataFile)
	setAside = metaPath + ".damaged-" + time.Now().Format("2006-01-02_15-04-05")
	if rnErr := os.Rename(metaPath, setAside); rnErr != nil {
		return Store{}, "", fmt.Errorf("%w (and it could not be set aside: %w)", err, rnErr)
	}
	_ = fsutil.SyncDir(dir)
	return Store{Keys: make(map[string]KeyMetadata)}, setAside, nil
}

// readStore reads, decrypts, and unmarshals a single metadata file.
func readStore(path string, identity age.Identity) (Store, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Store{}, err
	}

	plaintext, err := crypto.Decrypt(data, identity)
	if err != nil {
		return Store{}, err
	}
	defer crypto.ZeroBytes(plaintext)

	var s Store
	if err := json.Unmarshal(plaintext, &s); err != nil {
		return Store{}, ErrCorrupted
	}
	if s.Keys == nil {
		s.Keys = make(map[string]KeyMetadata)
	}
	return s, nil
}

// Save encrypts and atomically writes the store to dir/metadata.age.
func Save(s *Store, dir string, identity age.Identity) error {

	// Marshal a copy stamped with SavedAt and the current schema version; commit
	// both to the caller's store only after the write succeeds, so a failed Save
	// never leaves the in-memory store claiming state that never reached disk.
	saved := *s
	saved.SavedAt = time.Now()
	saved.SchemaVersion = CurrentSchemaVersion
	plaintext, err := json.Marshal(&saved)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCorrupted, err)
	}
	defer crypto.ZeroBytes(plaintext)

	x25519, ok := identity.(*age.X25519Identity)
	if !ok {
		return ErrInvalidIdentity
	}
	recipient := x25519.Recipient()

	ciphertext, err := crypto.Encrypt(plaintext, recipient)
	if err != nil {
		return err
	}

	metaPath := filepath.Join(dir, metadataFile)
	bakPath := metaPath + ".bak"

	metaMu.Lock()
	defer metaMu.Unlock()

	// Move the current file aside so any failure can roll it back.
	if err := os.Rename(metaPath, bakPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %w", ErrWriteFailed, err)
	}

	if err := fsutil.WriteAtomic(metaPath, ciphertext, 0600); err != nil {
		// Restore the previous file on any write failure (no-op if none existed).
		if rbErr := os.Rename(bakPath, metaPath); rbErr != nil && !errors.Is(rbErr, os.ErrNotExist) {
			return errors.Join(ErrWriteFailed, err, rbErr)
		}
		return fmt.Errorf("%w: %w", ErrWriteFailed, err)
	}

	// The new file is durably on disk (WriteAtomic fsynced it and the
	// directory), so it is now safe to drop the backup and commit SavedAt.
	_ = os.Remove(bakPath)
	s.SavedAt = saved.SavedAt
	s.SchemaVersion = saved.SchemaVersion
	return nil
}

// Get returns the metadata for the given fingerprint or ErrNotFound.
func Get(s Store, fingerprint string) (KeyMetadata, error) {

	if fingerprint == "" {
		return KeyMetadata{}, ErrInvalidFingerprint
	}

	meta, ok := s.Keys[fingerprint]
	if !ok {
		return KeyMetadata{}, ErrNotFound
	}

	return meta, nil
}

// Put inserts meta into the store. Returns ErrAlreadyExists if the fingerprint is taken.
func Put(s *Store, meta KeyMetadata) error {

	if meta.Fingerprint == "" {
		return ErrInvalidFingerprint
	}

	if _, ok := s.Keys[meta.Fingerprint]; ok {
		return ErrAlreadyExists
	}

	if meta.Tags == nil {
		meta.Tags = []string{}
	}

	if meta.LinkedHosts == nil {
		meta.LinkedHosts = []string{}
	}

	s.Keys[meta.Fingerprint] = meta
	return nil
}

// Update applies fn to the metadata entry identified by fingerprint.
func Update(s *Store, fingerprint string, fn func(*KeyMetadata)) error {

	if fingerprint == "" {
		return ErrInvalidFingerprint
	}

	meta, ok := s.Keys[fingerprint]
	if !ok {
		return ErrNotFound
	}

	if meta.Fingerprint != fingerprint {
		return ErrInvalidFingerprint
	}

	fn(&meta)
	// Save writes nil as null; the format has always had empty lists.
	if meta.Tags == nil {
		meta.Tags = []string{}
	}
	if meta.LinkedHosts == nil {
		meta.LinkedHosts = []string{}
	}
	s.Keys[fingerprint] = meta
	return nil
}

// Delete removes the metadata entry for fingerprint. Returns ErrNotFound if absent.
func Delete(s *Store, fingerprint string) error {
	if fingerprint == "" {
		return ErrInvalidFingerprint
	}

	if _, ok := s.Keys[fingerprint]; !ok {
		return ErrNotFound
	}

	delete(s.Keys, fingerprint)

	return nil
}
