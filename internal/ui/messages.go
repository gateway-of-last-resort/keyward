package ui

// Messages the root model handles from more than one screen, or that a screen
// sends for the root to act on. They live here, with the root, so a screen
// rewrite cannot drop one the root still needs.

import (
	"filippo.io/age"

	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

// configCreatedMsg hands a config created from the editor to the root model.
// The editor is rebuilt from the root's cfg on every visit, so without it the
// new config and any unsaved edits would be lost on the next tab switch.
type configCreatedMsg struct{ cfg *config.Config }

// khForgotMsg is emitted after an entry is removed from known_hosts, or when the
// file changed underneath the screen (err is then ErrEntryChanged and the list
// must be re-read so the user sees what is actually there).
type khForgotMsg struct {
	host string
	err  error
}

// backupResultMsg carries the outcome of a backup or a restore to the root.
type backupResultMsg struct {
	msg      string
	err      error
	restored bool
}

// settingsSSHDirChangedMsg is emitted when the user saves a new SSH dir path.
type settingsSSHDirChangedMsg struct{ sshDir string }

// vaultReadyMsg is emitted after a successful master key init or unlock.
type vaultReadyMsg struct {
	identity age.Identity
	store    storage.Store
	setAside string // damaged metadata file moved out of the way, if any
}

// vaultErrMsg is a failed setup, unlock or password change. The form takes
// it back: under the field the error names, else in the message area.
type vaultErrMsg struct{ err error }
