package ui

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// backupModel handles backup creation and restore with the identity unlocked at
// startup; the screen is only reachable after the vault is unlocked.
type backupModel struct {
	width, height int
	sshDir        string
	vaultDir      string
	identity      age.Identity

	backups       []string // paths of the existing backup files, newest first
	cursor        int      // selected backup index
	offset        int      // first visible row; see scrollOffset
	configUnsaved bool     // the config editor holds edits a restore would drop
}

func newBackupModel(sshDir, vaultDir string, identity age.Identity) backupModel {
	return backupModel{
		sshDir:   sshDir,
		vaultDir: vaultDir,
		identity: identity,
		backups:  listBackups(vaultDir),
	}
}

// errVaultLocked is shown if a backup action runs without an unlocked identity.
// The screen is reached only after unlock, so this guards a state the UI
// should never be in rather than prompting for a password.
var errVaultLocked = errors.New("vault is locked; restart keyward and unlock it")

// backupDeletedMsg reports a backup removed from the vault.
type backupDeletedMsg struct{}

func (m backupModel) update(msg tea.Msg) (backupModel, tea.Cmd) {
	switch msg := msg.(type) {
	case backupDeletedMsg:
		return m, tea.Batch(showStatus(statusSuccess, "backup deleted"), reloadCmd())
	case tea.KeyMsg:
		return m.updateIdle(msg)
	}
	return m, nil
}

func (m backupModel) updateIdle(msg tea.KeyMsg) (backupModel, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		if len(m.backups) > 0 {
			m.cursor = (m.cursor - 1 + len(m.backups)) % len(m.backups)
		}
	case "down", "j":
		if len(m.backups) > 0 {
			m.cursor = (m.cursor + 1) % len(m.backups)
		}
	case "b":
		if m.identity == nil {
			return m, showStatus(statusError, errVaultLocked.Error())
		}
		return m, runBusy("creating a backup", m.runBackupDirect(""))
	case "r":
		if len(m.backups) == 0 {
			return m, showStatus(statusNotice, "no backups found in "+app.BackupDir(m.vaultDir))
		}
		if m.identity == nil {
			return m, showStatus(statusError, errVaultLocked.Error())
		}
		// Restore overwrites files in ~/.ssh irreversibly, so it always asks
		// to confirm the backup under the cursor first.
		target := m.backups[m.cursor]
		return m, askConfirm(m.restoreQuestion(target), "restore",
			runBusy("restoring from "+filepath.Base(target), m.runBackupDirect(target)))
	case "d":
		if len(m.backups) > 0 {
			path, vaultDir := m.backups[m.cursor], m.vaultDir
			return m, askConfirm("delete backup "+filepath.Base(path)+"?", "delete", func() tea.Msg {
				if err := app.DeleteBackup(vaultDir, path); err != nil {
					return errMsg{err}
				}
				return backupDeletedMsg{}
			})
		}
	}
	return m, nil
}

// restoreQuestion asks before a restore overwrites the SSH directory.
func (m backupModel) restoreQuestion(target string) string {
	q := fmt.Sprintf("restore from %s? This overwrites files in %s and cannot be undone.",
		filepath.Base(target), m.sshDir)
	if m.configUnsaved {
		q += " Unsaved changes in the config editor will be lost."
	}
	return q
}

// runBackupDirect creates or restores a backup using the already-loaded identity.
// Pass restoreFile="" to create a new backup; pass a path to restore from it.
func (m backupModel) runBackupDirect(restoreFile string) tea.Cmd {
	identity := m.identity
	sshDir := m.sshDir
	vaultDir := m.vaultDir
	return func() tea.Msg {
		if restoreFile == "" {
			res, err := app.CreateBackup(sshDir, vaultDir, identity)
			if err != nil {
				return backupResultMsg{err: err}
			}
			return backupResultMsg{msg: backupSavedMsg(res)}
		}
		if err := app.RestoreBackup(restoreFile, sshDir, vaultDir, identity); err != nil {
			return backupResultMsg{err: err}
		}
		return backupResultMsg{msg: "restored from " + filepath.Base(restoreFile), restored: true}
	}
}

// backupSavedMsg builds the success line, appending honest notes when some files
// were left out of the archive or old backups couldn't be pruned.
func backupSavedMsg(res storage.BackupResult) string {
	msg := "backup saved: " + filepath.Base(res.Path)
	if len(res.Skipped) > 0 {
		msg += fmt.Sprintf(" (skipped %d unreadable or oversized: %s)", len(res.Skipped), strings.Join(res.Skipped, ", "))
	}
	if res.PruneErr != nil {
		msg += " (warning: old backups not pruned)"
	}
	return msg
}

type backupResultMsg struct {
	msg      string
	err      error
	restored bool
}

func (m backupModel) view() string {
	var sb strings.Builder

	sb.WriteString(sectionHeaderStyle.Width(m.width).Render("Backup / Restore") + "\n\n")

	if len(m.backups) == 0 {
		sb.WriteString(dimStyle.Render("  no backups found") + "\n")
		return sb.String()
	}
	sb.WriteString(" " + labelStyle.Render("Backups") + "\n")
	// Rows pad to the full width so the selection fill spans the line, like the
	// other lists.
	rowWidth := max(m.width-2, 1)
	rows := m.listRows()
	start := scrollOffset(m.offset, m.cursor, rows, len(m.backups))
	end := min(start+rows, len(m.backups))
	for i := start; i < end; i++ {
		name := fmt.Sprintf("%-*s", rowWidth, kit.FitRight(kit.StripControl(filepath.Base(m.backups[i])), rowWidth))
		if i == m.cursor {
			sb.WriteString(selectedRow(name) + "\n")
		} else {
			sb.WriteString("  " + name + "\n")
		}
	}
	if len(m.backups) > rows {
		sb.WriteString(dimStyle.Render(fmt.Sprintf("  %d–%d of %d", start+1, end, len(m.backups))) + "\n")
	}
	return sb.String()
}

// listRows is the number of backups that fit under the header and the
// "Backups" label (four rows), less the scroll hint when they do not all fit.
func (m backupModel) listRows() int {
	rows := m.height - 4
	if len(m.backups) > rows {
		rows--
	}
	return max(rows, 1)
}

func (m backupModel) syncScroll() backupModel {
	m.offset = scrollOffset(m.offset, m.cursor, m.listRows(), len(m.backups))
	return m
}

// listBackups returns the paths of the vault's backups, newest first.
func listBackups(vaultDir string) []string {
	var out []string
	for _, b := range app.ListBackups(vaultDir) {
		out = append(out, b.Path)
	}
	return out
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m backupModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	return m.syncScroll()
}

func (m backupModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	next, cmd := m.update(msg)
	return next.syncScroll(), cmd
}

func (m backupModel) bindings() []key.Binding {
	return []key.Binding{kit.KeyMove.Bind("move"), key.NewBinding(key.WithKeys("b"), key.WithHelp("b", "backup")),
		kit.KeyAct.Bind("restore"), kit.KeyDelete.Bind("delete")}
}

func (m backupModel) capturing() bool { return false }

func (m backupModel) inputLine(int) string { return "" }

func (m backupModel) summary() string { return fmt.Sprintf("%d backups", len(m.backups)) }

func (m backupModel) refresh(d *appData) screen {
	var paths []string
	for _, b := range d.backups {
		paths = append(paths, b.Path)
	}
	m.backups, m.identity, m.sshDir, m.vaultDir = paths, d.identity, d.sshDir, d.vaultDir
	m.configUnsaved = d.cfg != nil && d.cfg.Modified
	m.cursor = min(m.cursor, max(len(m.backups)-1, 0))
	return m.syncScroll()
}
