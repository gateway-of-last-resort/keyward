// Package app is what the TUI goes through for everything outside its own
// memory: the vault, key files, the ssh config, known_hosts, backups, ssh-agent
// and the clipboard. It does not depend on Bubble Tea: every operation is a
// plain function a screen runs in a command, and the platform differences
// (no ssh-agent on Windows, no clipboard tool on a bare Linux) are answered
// here once, as Caps, instead of in each screen.
package app

import (
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/knownhosts"
)

// Snapshot is what the screens show, read in one pass.
type Snapshot struct {
	SSHDir string
	Keys   []keys.Key
	Config *config.Config // nil when sshDir has no readable config
	// ConfigErr is why a config that exists could not be read (permissions,
	// a directory in its place); nil when there is none or it was read. A
	// screen must not offer to create a config while it is set.
	ConfigErr error
	// ConfigStats holds the file checks validating Config made during Load,
	// so a screen can validate it again without touching the disk.
	ConfigStats *StatCache
	Report      audit.AuditReport

	KnownHosts []knownhosts.Entry
	// KnownHostsErr is why known_hosts could not be read; the rest of the
	// snapshot is still good.
	KnownHostsErr error
	Backups       []Backup
}

// Load reads the keys and the config in sshDir and audits them, and reads
// known_hosts and the vault's backup list. A config that is missing or cannot
// be parsed leaves Config nil; a key directory that cannot be read is an
// error, so a caller can keep what it showed before.
func Load(sshDir, vaultDir string) (Snapshot, error) {
	ks, err := keys.Parse(sshDir)
	if err != nil {
		return Snapshot{SSHDir: sshDir}, err
	}
	var cfg *config.Config
	c, cfgErr := config.ParseFile(filepath.Join(sshDir, "config"))
	switch {
	case cfgErr == nil:
		cfg = &c
	case errors.Is(cfgErr, fs.ErrNotExist):
		cfgErr = nil
	}
	s := Snapshot{SSHDir: sshDir, Keys: ks, Config: cfg, ConfigErr: cfgErr, Report: audit.Run(ks, cfg, sshDir)}
	if cfg != nil {
		s.ConfigStats = &StatCache{}
		ValidateConfig(cfg, s.ConfigStats)
	}
	s.KnownHosts, s.KnownHostsErr = LoadKnownHosts(sshDir)
	if vaultDir != "" {
		s.Backups = ListBackups(vaultDir)
	}
	return s, nil
}

// Field names a form field an operation's failure is about.
type Field string

// The fields an operation can blame.
const (
	FieldFilename        Field = "filename"
	FieldDirectory       Field = "directory"
	FieldBits            Field = "bits"
	FieldPath            Field = "path"
	FieldPassphrase      Field = "passphrase"
	FieldCurrentPassword Field = "current-password"
	FieldNewPassword     Field = "new-password"
	FieldSSHDir          Field = "ssh-dir"
)

// FieldError is an operation failure the user fixes in one form field, so a
// form can show it under that field instead of in the message area.
type FieldError struct {
	Field Field
	Err   error
}

func (e *FieldError) Error() string { return e.Err.Error() }
func (e *FieldError) Unwrap() error { return e.Err }

// FieldOf returns the field err is about, if it is a FieldError.
func FieldOf(err error) (Field, bool) {
	var fe *FieldError
	if errors.As(err, &fe) {
		return fe.Field, true
	}
	return "", false
}

func onField(f Field, err error) error {
	if err == nil {
		return nil
	}
	return &FieldError{Field: f, Err: err}
}
