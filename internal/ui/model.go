// Package ui implements the TUI for Keyward using Bubble Tea.
package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	kagent "github.com/gateway-of-last-resort/keyward/internal/agent"
	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/knownhosts"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

// Screen identifies the active TUI screen.
type Screen int

const (
	ScreenSetup      Screen = iota // first-run: create master password
	ScreenUnlock                   // subsequent runs: enter master password
	ScreenKeys                     // list of SSH keys
	ScreenDetail                   // key detail view
	ScreenAudit                    // audit dashboard
	ScreenGenerate                 // key generation form
	ScreenConfig                   // SSH config editor
	ScreenKnownHosts               // known_hosts viewer
	ScreenBackup                   // backup / restore
	ScreenSettings                 // settings (password change, ssh dir, etc.)
)

// Model is the root Bubble Tea model.
// All application state lives here; screens read from it and emit Msgs to mutate it.
type Model struct {
	active Screen
	width  int
	height int

	// paths
	sshDir        string
	vaultDir      string
	masterKeyPath string

	// data
	keys     []keys.Key
	identity age.Identity
	store    *storage.Store
	cfg      *config.Config
	report   audit.AuditReport

	// sub-models
	setupView    setupModel
	unlockView   unlockModel
	keyList      keyListModel
	keyDetail    keyDetailModel
	auditView    auditModel
	genForm      generateModel
	cfgEditor    configModel
	knownHosts   knownHostsModel
	backupView   backupModel
	settingsView settingsModel

	// fingerprints currently loaded in the ssh-agent (empty if none/no agent)
	agentLoaded map[string]bool

	// message shown in the area above the hints; statusToken guards the fade
	// timer so a stale tick can't clear a newer message early.
	status      statusMsg
	statusToken int

	// saver orders background metadata saves; a pointer so every copy of the
	// value-typed Model shares it.
	saver *storeSaver
}

// storeSaver keeps background saves from landing out of order. Each saveStore
// Cmd runs on its own goroutine, so a later snapshot can reach the disk first;
// a save whose generation is older than the last one written is dropped.
type storeSaver struct {
	mu      sync.Mutex
	gen     uint64
	written uint64
}

// Version is shown in the Settings footer. main sets it to the ldflags-injected
// build version so the footer matches `keyward --version` (and the release tag)
// instead of drifting from a hardcoded string. Defaults to "dev" for local builds.
var Version = "dev"

// New creates a ready-to-run Model.
// It checks for an existing master key in vaultDir and starts with ScreenSetup
// (first run) or ScreenUnlock (vault already initialised).
func New(k []keys.Key, cfg *config.Config, report audit.AuditReport, sshDir, vaultDir string) Model {
	masterKeyPath := filepath.Join(vaultDir, "master.key")

	var initialScreen Screen
	var setupView setupModel
	var unlockView unlockModel

	if !crypto.MasterKeyExists(masterKeyPath) {
		initialScreen = ScreenSetup
		setupView = newSetupModel(vaultDir, masterKeyPath)
	} else {
		initialScreen = ScreenUnlock
		unlockView = newUnlockModel(vaultDir, masterKeyPath)
	}

	m := Model{
		active:        initialScreen,
		keys:          k,
		cfg:           cfg,
		report:        report,
		sshDir:        sshDir,
		vaultDir:      vaultDir,
		masterKeyPath: masterKeyPath,
		setupView:     setupView,
		unlockView:    unlockView,
		settingsView:  newSettingsModel(masterKeyPath, sshDir, vaultDir),
		saver:         &storeSaver{},
	}
	m.keyList = newKeyListModel(k, report.Results, sshDir)
	return m
}

// --- messages ---

// navigateMsg switches the active screen, carrying optional context.
type navigateMsg struct {
	to       Screen
	keyIndex int // used when navigating to ScreenDetail
}

// errMsg delivers a non-fatal error to the message area.
type errMsg struct{ err error }

// keysReloadedMsg carries refreshed keys, config, and audit report after an SSH dir change.
// sshDir is the directory that was scanned; err is non-nil when the scan failed,
// in which case keys/cfg/report are unset and the previous state must be kept.
type keysReloadedMsg struct {
	sshDir string
	keys   []keys.Key
	cfg    *config.Config
	report audit.AuditReport
	err    error
}

// keyGeneratedMsg is emitted when a new key has been created.
type keyGeneratedMsg struct{ key keys.Key }

// keyImportedMsg is emitted after an external key is copied into the SSH dir.
type keyImportedMsg struct{ key keys.Key }

// importKeyCmd imports the private key at path into sshDir with secure perms.
func importKeyCmd(sshDir, path string) tea.Cmd {
	return func() tea.Msg {
		k, err := keys.ImportKey(sshDir, path, keys.ImportOptions{})
		if err != nil {
			return errMsg{err}
		}
		return keyImportedMsg{key: k}
	}
}

// keyRotatedMsg is emitted after a successful key rotation.
type keyRotatedMsg struct {
	oldPath        string
	oldFingerprint string
	oldTags        []string
	oldNote        string
	newKey         keys.Key
}

// keyDeletedMsg is emitted after key files are removed from disk.
type keyDeletedMsg struct{ path string }

// keyMetaUpdatedMsg carries updated tags and note for a key.
type keyMetaUpdatedMsg struct {
	key  keys.Key
	tags []string
	note string
}

func navigate(s Screen) tea.Cmd {
	return func() tea.Msg { return navigateMsg{to: s} }
}

func navigateDetail(idx int) tea.Cmd {
	return func() tea.Msg { return navigateMsg{to: ScreenDetail, keyIndex: idx} }
}

// tabScreens is the ordered list of screens shown in the tab bar.
// ScreenDetail is intentionally excluded, since it's a sub-screen of ScreenKeys.
var tabScreens = []Screen{
	ScreenKeys,
	ScreenAudit,
	ScreenConfig,
	ScreenGenerate,
	ScreenKnownHosts,
	ScreenBackup,
	ScreenSettings,
}

var tabLabels = map[Screen]string{
	ScreenKeys:       "SSH Keys",
	ScreenAudit:      "Audit",
	ScreenConfig:     "Config",
	ScreenKnownHosts: "Known Hosts",
	ScreenGenerate:   "Generate",
	ScreenBackup:     "Backup",
	ScreenSettings:   "Settings",
}

// tabIndex returns the position of the active screen in tabScreens.
// Returns 0 for sub-screens (e.g. ScreenDetail).
func (m Model) tabIndex() int {
	for i, s := range tabScreens {
		if s == m.active {
			return i
		}
	}
	return 0
}

func (m Model) nextTab() tea.Cmd {
	idx := (m.tabIndex() + 1) % len(tabScreens)
	return navigate(tabScreens[idx])
}

func (m Model) prevTab() tea.Cmd {
	idx := (m.tabIndex() - 1 + len(tabScreens)) % len(tabScreens)
	return navigate(tabScreens[idx])
}

// --- Bubble Tea interface ---

// Init satisfies tea.Model.
func (m Model) Init() tea.Cmd { return refreshAgentCmd() }

// agentLoadedMsg carries the fingerprints currently loaded in the ssh-agent.
type agentLoadedMsg struct{ loaded map[string]bool }

// agentAddedMsg is emitted after a key is loaded into the ssh-agent.
type agentAddedMsg struct{}

// refreshAgentCmd queries the ssh-agent for its loaded fingerprints. A missing
// agent is not an error; it just yields an empty set.
func refreshAgentCmd() tea.Cmd {
	return func() tea.Msg {
		loaded, err := kagent.LoadedFingerprints()
		if err != nil {
			return agentLoadedMsg{loaded: map[string]bool{}}
		}
		return agentLoadedMsg{loaded: loaded}
	}
}

// addToAgentCmd loads key into the ssh-agent, decrypting with passphrase if set.
func addToAgentCmd(key keys.Key, passphrase []byte) tea.Cmd {
	return func() tea.Msg {
		defer crypto.ZeroBytes(passphrase)
		pem, err := os.ReadFile(key.PrivateKeyPath)
		if err != nil {
			return errMsg{err}
		}
		defer crypto.ZeroBytes(pem)
		comment := key.Comment
		if comment == "" {
			comment = filepath.Base(key.PrivateKeyPath)
		}
		if err := kagent.Add(pem, passphrase, comment); err != nil {
			return errMsg{err}
		}
		return agentAddedMsg{}
	}
}

// Update satisfies tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m = m.propagateSize()
		return m, nil

	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c":
			return m, tea.Quit
		case "q":
			// quit only from the keys list (and not while typing a query/path)
			if m.active == ScreenKeys && !m.keyList.searching && !m.keyList.importing {
				return m, tea.Quit
			}
		}
		// Tab / Shift+Tab cycle tabs globally, but not on auth or detail screens,
		// not when a config editor input is active (Tab switches key↔value fields there),
		// and not while typing in the key list (search/import).
		cfgBusy := m.active == ScreenConfig && m.cfgEditor.isBusy()
		settingsBusy := m.active == ScreenSettings && m.settingsView.isBusy()
		keysBusy := m.active == ScreenKeys && (m.keyList.searching || m.keyList.importing)
		if !cfgBusy && !settingsBusy && !keysBusy && m.active != ScreenDetail && m.active != ScreenSetup && m.active != ScreenUnlock {
			switch msg.String() {
			case "tab":
				return m, m.nextTab()
			case "shift+tab":
				return m, m.prevTab()
			}
		}

	case vaultReadyMsg:
		s := msg.store
		m.identity = msg.identity
		m.store = &s
		return m, navigate(ScreenKeys)

	case vaultErrMsg:
		return m.updateActive(msg)

	case navigateMsg:
		return m.navigate(msg)

	case errMsg:
		return m.setStatus(statusError, msg.err.Error())

	case statusMsg:
		return m.setStatus(msg.level, msg.text)

	case clearStatusMsg:
		if msg.token == m.statusToken && m.status.level != statusError {
			m = m.clearStatus()
		}
		return m, nil

	case agentLoadedMsg:
		m.agentLoaded = msg.loaded
		if m.active == ScreenDetail {
			m.keyDetail.inAgent = m.agentLoaded[m.keyDetail.key.Fingerprint]
		}
		return m, nil

	case agentAddedMsg:
		// Re-query the agent so the "loaded" status reflects the new key.
		m, cmd := m.setStatus(statusSuccess, "added to ssh-agent")
		return m, tea.Batch(cmd, refreshAgentCmd())

	case keyGeneratedMsg:
		// The form lets the key go to any directory. One outside the SSH dir
		// would vanish from the list at the next rescan, so say where it went
		// instead of listing it for now.
		if filepath.Clean(filepath.Dir(msg.key.PrivateKeyPath)) != filepath.Clean(m.sshDir) {
			m, cmd := m.setStatus(statusNotice, fmt.Sprintf(
				"key saved to %s (outside the SSH dir, so not shown in the list)", msg.key.PrivateKeyPath))
			return m, tea.Batch(cmd, navigate(ScreenKeys))
		}
		m.keys = append(m.keys, msg.key)
		m.report = audit.Run(m.keys, m.cfg, m.sshDir)
		m.keyList = newKeyListModel(m.keys, m.report.Results, m.sshDir)
		m, statusCmd := m.setStatus(statusSuccess, "generated "+msg.key.PrivateKeyPath)
		if m.store != nil && msg.key.Fingerprint != "" {
			_ = storage.Put(m.store, storage.KeyMetadata{
				Fingerprint: msg.key.Fingerprint,
				Tags:        []string{},
				LinkedHosts: []string{},
			})
			return m, tea.Batch(statusCmd, m.saveStore(), navigate(ScreenKeys))
		}
		return m, tea.Batch(statusCmd, navigate(ScreenKeys))

	case keyImportedMsg:
		m.keys = append(m.keys, msg.key)
		m.report = audit.Run(m.keys, m.cfg, m.sshDir)
		m.keyList = newKeyListModel(m.keys, m.report.Results, m.sshDir)
		// Rebuilding the list drops its width/height; setStatus pushes them back
		// so the viewport doesn't collapse to a single row.
		m, cmd := m.setStatus(statusSuccess, "imported "+msg.key.PrivateKeyPath)
		if m.store != nil && msg.key.Fingerprint != "" {
			_ = storage.Put(m.store, storage.KeyMetadata{
				Fingerprint: msg.key.Fingerprint,
				Tags:        []string{},
				LinkedHosts: []string{},
			})
			return m, tea.Batch(cmd, m.saveStore())
		}
		return m, cmd

	case keyRotatedMsg:
		for i, k := range m.keys {
			if k.PrivateKeyPath == msg.oldPath {
				m.keys[i] = msg.newKey
				break
			}
		}
		if m.store != nil {
			if msg.oldFingerprint != "" && !fingerprintInUse(m.keys, msg.oldFingerprint) {
				_ = storage.Delete(m.store, msg.oldFingerprint)
			}
			if msg.newKey.Fingerprint != "" {
				tags := msg.oldTags
				if tags == nil {
					tags = []string{}
				}
				_ = storage.Put(m.store, storage.KeyMetadata{
					Fingerprint:   msg.newKey.Fingerprint,
					Tags:          tags,
					Note:          msg.oldNote,
					LinkedHosts:   []string{},
					LastRotatedAt: time.Now(),
				})
			}
		}
		m.report = audit.Run(m.keys, m.cfg, m.sshDir)
		m.keyList = newKeyListModel(m.keys, m.report.Results, m.sshDir)
		m, statusCmd := m.setStatus(statusSuccess, "key rotated")
		rotCmds := []tea.Cmd{statusCmd}
		if m.store != nil {
			rotCmds = append(rotCmds, m.saveStore())
		}
		for i, k := range m.keys {
			if k.PrivateKeyPath == msg.newKey.PrivateKeyPath {
				rotCmds = append(rotCmds, navigateDetail(i))
				return m, tea.Batch(rotCmds...)
			}
		}
		rotCmds = append(rotCmds, navigate(ScreenKeys))
		return m, tea.Batch(rotCmds...)

	case keyMetaUpdatedMsg:
		fp := msg.key.Fingerprint
		if m.store != nil && fp != "" {
			if _, err := storage.Get(*m.store, fp); err == nil {
				_ = storage.Update(m.store, fp, func(meta *storage.KeyMetadata) {
					meta.Tags = msg.tags
					meta.Note = msg.note
				})
			} else {
				_ = storage.Put(m.store, storage.KeyMetadata{
					Fingerprint: fp,
					Tags:        msg.tags,
					Note:        msg.note,
					LinkedHosts: []string{},
				})
			}
			// refresh detail with updated metadata; match on identity, since keys
			// without a usable private path would all compare equal on that field
			for _, k := range m.keys {
				if k.IdentityPath() == msg.key.IdentityPath() {
					m.keyDetail = newKeyDetailModel(k, m.report.Results, m.store, m.agentLoaded[k.Fingerprint])
					break
				}
			}
			m = m.propagateSize()
			return m, m.saveStore()
		}
		return m, nil

	case keyDeletedMsg:
		for i, k := range m.keys {
			if k.IdentityPath() == msg.path {
				m.keys = append(m.keys[:i], m.keys[i+1:]...)
				if m.store != nil && k.Fingerprint != "" && !fingerprintInUse(m.keys, k.Fingerprint) {
					_ = storage.Delete(m.store, k.Fingerprint)
				}
				break
			}
		}
		m.report = audit.Run(m.keys, m.cfg, m.sshDir)
		m.keyList = newKeyListModel(m.keys, m.report.Results, m.sshDir)
		m, statusCmd := m.setStatus(statusSuccess, "key deleted")
		delCmds := []tea.Cmd{statusCmd}
		if m.store != nil {
			delCmds = append(delCmds, m.saveStore())
		}
		delCmds = append(delCmds, navigate(ScreenKeys))
		return m, tea.Batch(delCmds...)

	case configCreatedMsg:
		m.cfg = msg.cfg
		return m, nil

	case settingsSSHDirChangedMsg:
		// Don't commit the new dir or persist prefs yet. Wait for a
		// successful scan so a bad path can't blank the key list.
		return m, m.reloadKeysFrom(msg.sshDir)

	case keysReloadedMsg:
		if msg.err != nil {
			// Scan failed: keep current keys/config/report and surface the
			// error instead of wiping the list; the bad dir is not persisted.
			return m.setStatus(statusError, fmt.Sprintf("cannot use %s: %v", msg.sshDir, msg.err))
		}
		m = m.clearError()
		sameDir := msg.sshDir == m.sshDir
		m.sshDir = msg.sshDir
		m.settingsView.sshDir = msg.sshDir
		m.keys = msg.keys
		m.report = msg.report
		m.cfg = msg.cfg // nil if no config found at new SSH dir
		if sameDir {
			// A rescan after a config save: keep the editor's cursor and its
			// "saved" message instead of rebuilding it, which wiped both.
			m.cfgEditor = m.cfgEditor.withConfig(m.cfg)
		} else {
			m.cfgEditor = newConfigModel(m.cfg, m.sshDir, storage.ConfigHistoryDir(m.vaultDir))
		}
		m.keyList = newKeyListModel(m.keys, m.report.Results, m.sshDir)
		// Rebuilding those two screens drops their width/height; push the sizes
		// back before returning. Without this the panes render with height 0:
		// their row windows clamp to a single line, until the next navigation
		// happens to call propagateSize again.
		m = m.propagateSize()
		// Persist the SSH dir only after a successful scan.
		return m, m.savePrefs()

	case khForgotMsg:
		// Re-read known_hosts and rebuild the screen so the removed entry is
		// gone; keep the cursor in range and restore sizing.
		cursor, offset := m.knownHosts.cursor, m.knownHosts.offset
		path := m.knownHosts.path
		entries, err := knownhosts.Parse(path)
		if err != nil {
			return m.setStatus(statusError, err.Error())
		}
		m.knownHosts = newKnownHostsModel(entries, m.sshDir, path)
		if cursor >= len(entries) {
			cursor = len(entries) - 1
		}
		if cursor < 0 {
			cursor = 0
		}
		m.knownHosts.cursor, m.knownHosts.offset = cursor, offset
		m = m.propagateSize().syncScroll()
		if msg.err != nil {
			return m.setStatus(statusError, fmt.Sprintf("%s not forgotten: %v; the list was reloaded", msg.host, msg.err))
		}
		return m.setStatus(statusSuccess, "forgot "+msg.host)

	case backupResultMsg:
		m.backupView, _ = m.backupView.update(msg)
		if msg.err != nil {
			return m.setStatus(statusError, msg.err.Error())
		}
		m, statusCmd := m.setStatus(statusSuccess, msg.msg)
		if msg.restored {
			// Restore overwrote metadata.age on disk. Reload the in-memory store
			// from it, otherwise the restored tags/notes stay invisible until a
			// restart and the next metadata Save clobbers the just-restored file
			// with the stale store.
			if m.identity != nil {
				s, err := storage.Load(m.vaultDir, m.identity)
				if err != nil {
					// Without the store nothing is saved, so the stale copy in
					// memory cannot overwrite the file that was just restored.
					m.store = nil
					m, statusCmd = m.setStatus(statusError,
						"restored, but the metadata could not be reloaded (restart keyward): "+err.Error())
				} else {
					m.store = &s
				}
			}
			return m, tea.Batch(statusCmd, m.reloadKeys())
		}
		return m, statusCmd
	}

	return m.updateActive(msg)
}

var frameStyle = lipgloss.NewStyle().
	Border(lipgloss.RoundedBorder()).
	BorderForeground(ColorBorder)

// View satisfies tea.Model.
func (m Model) View() string {
	title := m.titleBar()
	status := m.statusBar()
	message := m.messageLines()

	// The frame is one row shorter than the terminal; its border takes a row
	// above and below. The body fills what is left so the hints stay pinned to
	// the bottom, minus the message area (a blank row, then the message) when
	// there is something to say.
	rows := m.height - 3 - lipgloss.Height(title) - lipgloss.Height(status)
	if len(message) > 0 {
		rows -= len(message) + 1
	}
	lines := strings.Split(title, "\n")
	body := strings.Split(strings.TrimRight(m.viewActive(), "\n"), "\n")
	lines = append(lines, body...)
	for i := len(body); i < rows; i++ {
		lines = append(lines, "")
	}
	if len(message) > 0 {
		lines = append(lines, "")
		lines = append(lines, message...)
	}
	lines = append(lines, strings.Split(status, "\n")...)
	return frameStyle.Render(strings.Join(lines, "\n"))
}

// --- navigation ---

func (m Model) navigate(msg navigateMsg) (Model, tea.Cmd) {
	// An error belongs to the screen it happened on and stays until the user
	// leaves it; timed messages run out on their own, even across a switch.
	if msg.to != m.active {
		m = m.clearError()
	}
	m.active = msg.to
	var parseErr error
	switch msg.to {
	case ScreenDetail:
		if msg.keyIndex >= 0 && msg.keyIndex < len(m.keys) {
			m.keyDetail = newKeyDetailModel(m.keys[msg.keyIndex], m.report.Results, m.store, m.agentLoaded[m.keys[msg.keyIndex].Fingerprint])
		}
	case ScreenAudit:
		m.auditView = newAuditModel(m.report)
	case ScreenGenerate:
		m.genForm = newGenerateModel(m.sshDir)
	case ScreenConfig:
		m.cfgEditor = newConfigModel(m.cfg, m.sshDir, storage.ConfigHistoryDir(m.vaultDir))
	case ScreenKnownHosts:
		path := filepath.Join(m.sshDir, "known_hosts")
		entries, err := knownhosts.Parse(path)
		parseErr = err
		m.knownHosts = newKnownHostsModel(entries, m.sshDir, path)
	case ScreenBackup:
		m.backupView = newBackupModel(m.sshDir, m.vaultDir, m.identity)
	case ScreenSettings:
		m.settingsView = newSettingsModel(m.masterKeyPath, m.sshDir, m.vaultDir)
	}
	m = m.propagateSize()
	if parseErr != nil {
		return m.setStatus(statusError, parseErr.Error())
	}
	return m, nil
}

// --- delegation ---

func (m Model) updateActive(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch m.active {
	case ScreenSetup:
		m.setupView, cmd = m.setupView.update(msg)
	case ScreenUnlock:
		m.unlockView, cmd = m.unlockView.update(msg)
	case ScreenKeys:
		m.keyList, cmd = m.keyList.update(msg)
	case ScreenDetail:
		m.keyDetail, cmd = m.keyDetail.update(msg)
	case ScreenAudit:
		m.auditView, cmd = m.auditView.update(msg)
	case ScreenGenerate:
		m.genForm, cmd = m.genForm.update(msg)
	case ScreenConfig:
		m.cfgEditor, cmd = m.cfgEditor.update(msg)
		if m.cfgEditor.saved {
			m.cfgEditor.saved = false
			// The config on disk just changed; re-scan and re-run the audit so the
			// grade and findings reflect the save instead of going stale until the
			// next restart or key operation.
			cmd = tea.Batch(cmd, m.reloadKeys())
		}
	case ScreenKnownHosts:
		m.knownHosts, cmd = m.knownHosts.update(msg)
	case ScreenBackup:
		m.backupView, cmd = m.backupView.update(msg)
	case ScreenSettings:
		m.settingsView, cmd = m.settingsView.update(msg)
	}
	// A confirmation opening or closing resizes the message area, so the screens
	// get their new height before the lists re-check their scroll windows.
	return m.propagateSize().syncScroll(), cmd
}

// syncScroll keeps every scrollable list's window around its cursor after a
// change in cursor position or available height.
func (m Model) syncScroll() Model {
	m.keyList = m.keyList.syncScroll()
	m.auditView = m.auditView.syncScroll()
	m.cfgEditor = m.cfgEditor.syncScroll()
	m.knownHosts = m.knownHosts.syncScroll()
	return m
}

func (m Model) viewActive() string {
	switch m.active {
	case ScreenSetup:
		return m.setupView.view()
	case ScreenUnlock:
		return m.unlockView.view()
	case ScreenKeys:
		return m.keyList.view()
	case ScreenDetail:
		return m.keyDetail.view()
	case ScreenAudit:
		return m.auditView.view()
	case ScreenGenerate:
		return m.genForm.view()
	case ScreenConfig:
		return m.cfgEditor.view()
	case ScreenKnownHosts:
		return m.knownHosts.view()
	case ScreenBackup:
		return m.backupView.view()
	case ScreenSettings:
		return m.settingsView.view()
	}
	return ""
}

// renderWidth returns the effective outer width, capped at contentWidth.
func (m Model) renderWidth() int {
	if m.width < contentWidth {
		return m.width
	}
	return contentWidth
}

// innerWidth returns the content width available inside the border frame.
func (m Model) innerWidth() int {
	w := m.renderWidth() - 2
	if w < 0 {
		return 0
	}
	return w
}

func (m Model) propagateSize() Model {
	w := m.innerWidth()
	// chrome: border(2) + app line + blank + tab bar + top sep + bottom sep + status hint = 8 lines,
	// plus the message area while it is shown
	avail := m.height - 8 - m.messageHeight()
	if avail < 1 {
		avail = 1
	}
	m.setupView.width, m.setupView.height = w, avail
	m.unlockView.width, m.unlockView.height = w, avail
	m.keyList.width, m.keyList.height = w, avail
	m.keyDetail.width, m.keyDetail.height = w, avail
	m.auditView.width, m.auditView.height = w, avail
	m.genForm.width, m.genForm.height = w, avail
	m.cfgEditor.width, m.cfgEditor.height = w, avail
	m.knownHosts.width, m.knownHosts.height = w, avail
	m.backupView.width, m.backupView.height = w, avail
	m.settingsView.width, m.settingsView.height = w, avail
	return m
}

// --- title bar + tab bar ---

var (
	titleAppStyle   = lipgloss.NewStyle().Bold(true).Foreground(colText)
	titleRightStyle = lipgloss.NewStyle().Foreground(colTextDim)
	titleSepStyle   = lipgloss.NewStyle().Foreground(colBorder)

	tabActiveStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColorMint).
			BorderStyle(lipgloss.NormalBorder()).
			BorderBottom(true).
			BorderForeground(ColorMint).
			Padding(0, 1)

	tabInactiveStyle = lipgloss.NewStyle().
				Foreground(colorDim).
				Padding(0, 1)
)

func (m Model) titleBar() string {
	w := m.innerWidth()
	sep := titleSepStyle.Render(strings.Repeat("─", w))

	// Auth screens get a minimal single-line header with no tab bar.
	if m.active == ScreenSetup || m.active == ScreenUnlock {
		return titleAppStyle.Render("Keyward") + "\n" + sep
	}

	// ── app name line ───────────────────────────────────────────
	left := titleAppStyle.Render("Keyward")
	extra := ""
	switch m.active {
	case ScreenKeys, ScreenDetail:
		extra = fmt.Sprintf("%d keys", len(m.keys))
	case ScreenAudit:
		extra = fmt.Sprintf("grade %s  ·  %d/100", m.report.Grade, m.report.Points)
	}
	right := titleRightStyle.Render(extra)
	gap := w - lipgloss.Width(left) - lipgloss.Width(right)
	if gap < 1 {
		gap = 1
	}
	appLine := left + strings.Repeat(" ", gap) + right + "\n"

	// ── tab bar ─────────────────────────────────────────────────
	activeIdx := m.tabIndex()
	tabItems := make([]string, len(tabScreens))
	for i, s := range tabScreens {
		label := tabLabels[s]
		if i == activeIdx {
			tabItems[i] = tabActiveStyle.Render(label)
		} else {
			tabItems[i] = tabInactiveStyle.Render(label)
		}
	}
	tabBar := lipgloss.JoinHorizontal(lipgloss.Top, tabItems...)

	return appLine + "\n" + tabBar + "\n" + sep
}

// --- status bar ---

var (
	statusSepStyle = lipgloss.NewStyle().Foreground(colBorder)
	statusBarStyle = lipgloss.NewStyle().Foreground(colTextDim)
	errorBarStyle  = lipgloss.NewStyle().Foreground(colRed).Bold(true)
)

func (m Model) statusBar() string {
	w := m.innerWidth()
	sep := statusSepStyle.Render(strings.Repeat("─", w))
	hints := screenHint(m.active)
	switch m.active {
	case ScreenDetail:
		hints = m.keyDetail.hints()
	case ScreenConfig:
		hints = m.cfgEditor.hints()
	case ScreenBackup:
		hints = m.backupView.hints()
	case ScreenSettings:
		hints = m.settingsView.hints()
	case ScreenKnownHosts:
		hints = m.knownHosts.hints()
	}
	// While a question waits in the message area, its answer keys are these
	// hints: show them in the question's yellow so the two read together.
	style := statusBarStyle
	if m.prompt() != "" {
		style = warnMsgStyle
	}
	// One column of gutter so the hints don't touch the frame; cut rather than
	// let a long hint line push the frame wider than the window.
	return sep + "\n" + style.Render(fitRight(" "+hints, w))
}

func screenHint(s Screen) string {
	nav := "tab / shift+tab  switch screens"
	switch s {
	case ScreenSetup:
		return "tab / enter  next field  ·  ctrl+c quit"
	case ScreenUnlock:
		return "enter  unlock  ·  ctrl+c quit"
	case ScreenKeys:
		return "↑/↓ navigate  ·  enter detail  ·  / search  ·  i import  ·  q quit  ·  " + nav
	case ScreenAudit:
		return "↑/↓ navigate  ·  esc  back  · " + nav
	case ScreenGenerate:
		return "↑/↓ next field  ·  space toggle  ·  enter confirm  ·  esc cancel  ·  " + nav
	case ScreenConfig:
		return "↑/↓ j/k navigate  ·  enter open  ·  a add  ·  e edit  ·  t toggle  ·  s save  ·  " + nav
	case ScreenKnownHosts:
		return "↑/↓ j/k navigate  ·  d forget  ·  esc back  ·  " + nav
	case ScreenBackup:
		return "↑/↓  navigate  ·  b  backup  ·  r  restore  ·  d  delete  ·  esc  back  ·  " + nav
	case ScreenSettings:
		return "↑/↓  navigate  ·  enter  select  ·  esc  back  ·  " + nav
	}
	return nav
}

// fingerprintInUse reports whether a listed key has fingerprint fp. Metadata is
// stored per fingerprint, so two files holding one key share an entry, and it
// must outlive either file alone.
func fingerprintInUse(ks []keys.Key, fp string) bool {
	for _, k := range ks {
		if k.Fingerprint == fp {
			return true
		}
	}
	return false
}

// saveStore encrypts and writes the metadata store to disk in a background command.
func (m Model) saveStore() tea.Cmd {
	if m.store == nil {
		return nil
	}
	// Snapshot the store's map so the background Save marshals a stable copy. The
	// main loop may mutate m.store (fast successive metadata edits) while Save is
	// running, which would otherwise be a concurrent map read/write and crash the
	// runtime.
	snapshot := *m.store
	snapshot.Keys = make(map[string]storage.KeyMetadata, len(m.store.Keys))
	for k, v := range m.store.Keys {
		snapshot.Keys[k] = v
	}
	identity := m.identity
	vaultDir := m.vaultDir
	saver := m.saver
	var gen uint64
	if saver != nil {
		saver.mu.Lock()
		saver.gen++
		gen = saver.gen
		saver.mu.Unlock()
	}
	return func() tea.Msg {
		if saver != nil {
			saver.mu.Lock()
			defer saver.mu.Unlock()
			if gen < saver.written {
				return nil
			}
		}
		if err := storage.Save(&snapshot, vaultDir, identity); err != nil {
			return errMsg{err}
		}
		if saver != nil {
			saver.written = gen
		}
		return nil
	}
}

// savePrefs persists current preferences (SSH dir) to disk in a background command.
func (m Model) savePrefs() tea.Cmd {
	vaultDir := m.vaultDir
	sshDir := m.sshDir
	return func() tea.Msg {
		if err := storage.SavePrefs(vaultDir, storage.Prefs{SSHDir: sshDir}); err != nil {
			return errMsg{fmt.Errorf("SSH directory not saved for the next start: %w", err)}
		}
		return nil
	}
}

// reloadKeys re-scans the current sshDir, reloads SSH config, and re-runs the audit.
func (m Model) reloadKeys() tea.Cmd {
	return m.reloadKeysFrom(m.sshDir)
}

// reloadKeysFrom re-scans sshDir, reloads SSH config, and re-runs the audit in a
// background command. On scan failure it returns keysReloadedMsg{err: ...} so the
// caller can keep the previous state instead of blanking the key list.
func (m Model) reloadKeysFrom(sshDir string) tea.Cmd {
	return func() tea.Msg {
		ks, err := keys.Parse(sshDir)
		if err != nil {
			return keysReloadedMsg{sshDir: sshDir, err: err}
		}
		var newCfg *config.Config
		if c, err := config.ParseFile(filepath.Join(sshDir, "config")); err == nil {
			newCfg = &c
		}
		report := audit.Run(ks, newCfg, sshDir)
		return keysReloadedMsg{sshDir: sshDir, keys: ks, cfg: newCfg, report: report}
	}
}
