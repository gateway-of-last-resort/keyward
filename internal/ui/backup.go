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
	"github.com/gateway-of-last-resort/keyward/internal/config"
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

	backups []app.Backup // newest first
	list    kit.List
	cfg     *config.Config // the config editor's, which may hold unsaved edits
}

func newBackupModel(sshDir, vaultDir string, identity age.Identity) backupModel {
	backups := app.ListBackups(vaultDir)
	return backupModel{
		sshDir:   sshDir,
		vaultDir: vaultDir,
		identity: identity,
		backups:  backups,
		list:     kit.NewList(len(backups)),
	}
}

// errVaultLocked is shown if a backup action runs without an unlocked identity.
// The screen is reached only after unlock, so this guards a state the UI
// should never be in rather than prompting for a password.
var errVaultLocked = errors.New("vault is locked; restart keyward and unlock it")

// backupDeletedMsg reports a backup removed from the vault.
type backupDeletedMsg struct{}

const noBackups = "no backups · press a to create one"

func backupID(b app.Backup) string { return b.Path }

func (m backupModel) selected() (app.Backup, bool) {
	if c := m.list.Cursor(); c < len(m.backups) {
		return m.backups[c], true
	}
	return app.Backup{}, false
}

// configUnsaved reports edits in the config editor that are not on disk.
func (m backupModel) configUnsaved() bool { return m.cfg != nil && m.cfg.Modified }

// layout gives the list the rows left under the table header and above the
// footer.
func (m backupModel) layout() backupModel {
	m.list = m.list.SetRows(kit.ListRows(m.list.Len(), m.height-2))
	return m
}

// ── keys ─────────────────────────────────────────────────────────────────────

func (m backupModel) update(msg tea.Msg) (backupModel, tea.Cmd) {
	switch msg := msg.(type) {
	case backupDeletedMsg:
		return m, tea.Batch(showStatus(statusSuccess, "backup deleted"), reloadCmd())
	case tea.KeyMsg:
		return m.updateKey(msg)
	}
	return m, nil
}

func (m backupModel) updateKey(msg tea.KeyMsg) (backupModel, tea.Cmd) {
	if l, ok := m.list.Update(msg); ok {
		m.list = l
		return m, nil
	}
	target, ok := m.selected()
	switch {
	case kit.KeyAdd.Is(msg):
		if m.identity == nil {
			return m, showStatus(statusError, errVaultLocked.Error())
		}
		backup := runBusy("creating a backup", m.runBackupDirect(""))
		if !m.configUnsaved() {
			return m, backup
		}
		// The backup reads the config from disk, so it would miss the edits.
		question := kit.DisplayPath(filepath.Join(m.sshDir, "config")) +
			" has unsaved changes the backup would miss. Save them first?"
		return m, askChoice(question, "save first", saveConfigThen(backup), "back up without them", backup)
	case kit.KeyAct.Is(msg):
		if !ok {
			return m, showStatus(statusNotice, noBackups)
		}
		if m.identity == nil {
			return m, showStatus(statusError, errVaultLocked.Error())
		}
		// Restore overwrites files in ~/.ssh irreversibly, so it always asks
		// to confirm the backup under the cursor first.
		return m, askConfirm(m.restoreQuestion(target.Path), "restore",
			runBusy("restoring from "+target.Name, m.runBackupDirect(target.Path)))
	case kit.KeyDelete.Is(msg):
		if !ok {
			return m, showStatus(statusNotice, noBackups)
		}
		vaultDir := m.vaultDir
		return m, askConfirm(fmt.Sprintf("delete backup %s? This cannot be undone", target.Name), "delete",
			runBusy("deleting "+target.Name, func() tea.Msg {
				if err := app.DeleteBackup(vaultDir, target.Path); err != nil {
					return errMsg{err}
				}
				return backupDeletedMsg{}
			}))
	}
	return m, nil
}

// restoreQuestion asks before a restore overwrites the SSH directory.
func (m backupModel) restoreQuestion(target string) string {
	q := fmt.Sprintf("restore from %s? This overwrites files in %s and cannot be undone",
		filepath.Base(target), kit.DisplayPath(m.sshDir))
	if m.configUnsaved() {
		q += ". Unsaved changes in the config editor will be lost"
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

// ── view ─────────────────────────────────────────────────────────────────────

const (
	backupNameWidth = 40 // the Name column before a longer name widens it
	backupDateWidth = 16
	backupSizeWidth = 10
)

func (m backupModel) table() kit.Table {
	avail := m.width - 2 - kit.RightMargin
	name := backupNameWidth
	for _, b := range m.backups {
		name = max(name, kit.Width(b.Name))
	}
	name = min(name, max(avail-backupDateWidth-backupSizeWidth-4, 20))
	return kit.NewTable(avail,
		kit.Column{Title: "Backup", Width: name},
		kit.Column{Title: "Date", Width: backupDateWidth, Drop: 1},
		kit.Column{Title: "Size", Width: backupSizeWidth, Drop: 2},
	)
}

// backupDate and backupSize show "-" for a backup whose file could not be
// read for them.
func backupDate(b app.Backup) string {
	if b.Time.IsZero() {
		return kit.Dash("")
	}
	return b.Time.Format("2006-01-02 15:04")
}

func backupSize(b app.Backup) string {
	switch {
	case b.Time.IsZero():
		return kit.Dash("")
	case b.Size < 1<<10:
		return fmt.Sprintf("%d B", b.Size)
	case b.Size < 1<<20:
		return fmt.Sprintf("%.1f KB", float64(b.Size)/(1<<10))
	}
	return fmt.Sprintf("%.1f MB", float64(b.Size)/(1<<20))
}

func (m backupModel) view() string {
	if len(m.backups) == 0 {
		return kit.Empty(noBackups)
	}
	t := m.table()
	lines := t.Header(m.width)
	start, end := m.list.Window()
	for i := start; i < end; i++ {
		b, selected := m.backups[i], i == m.list.Cursor()
		row := t.Row(
			kit.Cell{Text: b.Name},
			kit.Cell{Text: backupDate(b)},
			kit.Cell{Text: backupSize(b), Style: faintUnless(selected)},
		)
		lines = append(lines, kit.Row(row, m.width-kit.RightMargin, selected))
	}
	return strings.Join(append(lines, m.list.Footer()...), "\n")
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m backupModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	return m.layout()
}

func (m backupModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	next, cmd := m.update(msg)
	return next, cmd
}

func (m backupModel) actions() []key.Binding {
	out := []key.Binding{kit.KeyAdd.Bind("new backup")}
	if len(m.backups) > 0 {
		out = append(out, kit.KeyAct.Bind("restore"), kit.KeyDelete.Bind("delete"))
	}
	return out
}

func (m backupModel) bindings() []key.Binding {
	return withMove(m.list, m.actions())
}

func (m backupModel) helpBindings() []key.Binding { return append(kit.ListKeys(), m.actions()...) }

func (m backupModel) capturing() bool { return false }

func (m backupModel) inputLine(int) string { return "" }

func (m backupModel) summary() string { return countNoun(len(m.backups), "backup", "backups") }

func (m backupModel) refresh(d *appData) screen {
	at := keepSelection(m.backups, d.backups, m.list.Cursor(), backupID)
	m.backups, m.identity, m.sshDir, m.vaultDir = d.backups, d.identity, d.sshDir, d.vaultDir
	m.cfg = d.cfg
	m.list = m.list.SetLen(len(m.backups)).Select(at)
	return m.layout()
}
