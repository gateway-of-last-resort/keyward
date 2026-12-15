// Package ui implements the TUI for Keyward using Bubble Tea.
package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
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

	// quitPending is set while the "quit without saving the config?" question
	// waits for its answer.
	quitPending bool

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
	bakPath        string // where the old private key is kept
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
		return m.propagateSize(), nil

	case tea.KeyMsg:
		if m.quitPending {
			m.quitPending = false
			if k := msg.String(); k == "q" || k == "ctrl+c" {
				return m, tea.Quit
			}
			return m.propagateSize().syncScroll(), nil
		}
		if next, cmd, ok := m.globalKey(msg); ok {
			return next, cmd
		}

	case quitMsg:
		return m.quit()

	case vaultReadyMsg:
		s := msg.store
		m.identity = msg.identity
		m.store = &s
		if msg.setAside != "" {
			return m, tea.Sequence(navigate(ScreenKeys), showStatus(statusError,
				"the metadata file was damaged and is kept as "+filepath.Base(msg.setAside)+
					"; tags and notes start empty. A backup on the Backup screen can bring them back"))
		}
		return m, navigate(ScreenKeys)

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
		m, cmd := m.setStatus(statusSuccess, "added to ssh-agent")
		return m, tea.Batch(cmd, refreshAgentCmd())

	case keyGeneratedMsg:
		return m.keyGenerated(msg)

	case keyImportedMsg:
		m.keys = withKey(m.keys, msg.key)
		m = m.reaudit()
		m, cmd := m.setStatus(statusSuccess, "imported "+msg.key.PrivateKeyPath)
		return m, tea.Batch(cmd, m.trackNewKey(msg.key))

	case keyRotatedMsg:
		return m.keyRotated(msg)

	case keyMetaUpdatedMsg:
		return m.keyMetaUpdated(msg)

	case keyDeletedMsg:
		return m.keyDeleted(msg)

	case configCreatedMsg:
		m.cfg = msg.cfg
		return m, nil

	case settingsSSHDirChangedMsg:
		// The new dir is committed and persisted only after a successful scan,
		// so a bad path cannot blank the key list.
		return m, m.reloadKeysFrom(msg.sshDir)

	case keysReloadedMsg:
		return m.keysReloaded(msg)

	case khForgotMsg:
		return m.khForgot(msg)

	case backupResultMsg:
		return m.backupResult(msg)
	}

	return m.updateActive(msg)
}

// globalKey handles the keys that work on every screen: ctrl+c, and tab and
// shift+tab wherever they are not part of the screen's own input. ok is false
// when the key belongs to the active screen.
func (m Model) globalKey(msg tea.KeyMsg) (Model, tea.Cmd, bool) {
	if msg.String() == "ctrl+c" {
		next, cmd := m.quit()
		return next, cmd, true
	}
	switch m.active {
	case ScreenDetail, ScreenSetup, ScreenUnlock:
		return m, nil, false
	case ScreenConfig:
		if m.cfgEditor.isBusy() {
			return m, nil, false
		}
	case ScreenSettings:
		if m.settingsView.isBusy() {
			return m, nil, false
		}
	case ScreenKeys:
		if m.keyList.searching || m.keyList.importing {
			return m, nil, false
		}
	}
	switch msg.String() {
	case "tab":
		return m, m.nextTab(), true
	case "shift+tab":
		return m, m.prevTab(), true
	}
	return m, nil, false
}

// quitMsg asks the root model to quit; a screen sends it instead of tea.Quit so
// unsaved config edits are asked about first.
type quitMsg struct{}

// quit exits, or first asks when the config editor holds unsaved edits.
func (m Model) quit() (Model, tea.Cmd) {
	if m.cfg == nil || !m.cfg.Modified {
		return m, tea.Quit
	}
	m.quitPending = true
	return m.propagateSize().syncScroll(), nil
}

// reaudit re-runs the audit over m.keys and rebuilds the key list from it. The
// rebuilt list has no size until the next propagateSize, which setStatus does.
func (m Model) reaudit() Model {
	m.report = audit.Run(m.keys, m.cfg, m.sshDir)
	m.keyList = newKeyListModel(m.keys, m.report.Results, m.sshDir)
	return m
}

// trackNewKey gives a key that just appeared an empty metadata entry and
// returns the command that saves it, or nil when there is nothing to save.
func (m Model) trackNewKey(k keys.Key) tea.Cmd {
	if m.store == nil || k.Fingerprint == "" {
		return nil
	}
	_ = storage.Put(m.store, storage.KeyMetadata{Fingerprint: k.Fingerprint})
	return m.saveStore()
}

func (m Model) keyGenerated(msg keyGeneratedMsg) (Model, tea.Cmd) {
	// The form lets the key go to any directory. One outside the SSH dir
	// would vanish from the list at the next rescan, so say where it went
	// instead of listing it for now.
	if filepath.Clean(filepath.Dir(msg.key.PrivateKeyPath)) != filepath.Clean(m.sshDir) {
		m, cmd := m.setStatus(statusNotice, fmt.Sprintf(
			"key saved to %s (outside the SSH dir, so not shown in the list)", msg.key.PrivateKeyPath))
		return m, tea.Batch(cmd, navigate(ScreenKeys))
	}
	m.keys = withKey(m.keys, msg.key)
	m = m.reaudit()
	m, cmd := m.setStatus(statusSuccess, "generated "+msg.key.PrivateKeyPath)
	return m, tea.Batch(cmd, m.trackNewKey(msg.key), navigate(ScreenKeys))
}

func (m Model) keyRotated(msg keyRotatedMsg) (Model, tea.Cmd) {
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
			_ = storage.Put(m.store, storage.KeyMetadata{
				Fingerprint:   msg.newKey.Fingerprint,
				Tags:          msg.oldTags,
				Note:          msg.oldNote,
				LastRotatedAt: time.Now(),
			})
		}
	}
	m = m.reaudit()
	text := "key rotated"
	if msg.bakPath != "" {
		text += "; the old pair is kept as " + filepath.Base(msg.bakPath) + " and .pub.bak"
	}
	m, cmd := m.setStatus(statusSuccess, text)
	next := navigate(ScreenKeys)
	for i, k := range m.keys {
		if k.PrivateKeyPath == msg.newKey.PrivateKeyPath {
			next = navigateDetail(i)
			break
		}
	}
	return m, tea.Batch(cmd, m.saveStore(), next)
}

func (m Model) keyMetaUpdated(msg keyMetaUpdatedMsg) (Model, tea.Cmd) {
	fp := msg.key.Fingerprint
	if m.store == nil || fp == "" {
		return m, nil
	}
	if _, err := storage.Get(*m.store, fp); err == nil {
		_ = storage.Update(m.store, fp, func(meta *storage.KeyMetadata) {
			meta.Tags = msg.tags
			meta.Note = msg.note
		})
	} else {
		_ = storage.Put(m.store, storage.KeyMetadata{Fingerprint: fp, Tags: msg.tags, Note: msg.note})
	}
	// Match on identity: keys without a usable private path would all compare
	// equal on that field.
	for _, k := range m.keys {
		if k.IdentityPath() == msg.key.IdentityPath() {
			m.keyDetail = m.detailFor(k)
			break
		}
	}
	return m.propagateSize(), m.saveStore()
}

func (m Model) detailFor(k keys.Key) keyDetailModel {
	d := newKeyDetailModel(k, m.report.Results, m.store, m.agentLoaded[k.Fingerprint])
	d.hosts = keyHosts(m.cfg, k)
	return d
}

func (m Model) keyDeleted(msg keyDeletedMsg) (Model, tea.Cmd) {
	for i, k := range m.keys {
		if k.IdentityPath() == msg.path {
			m.keys = append(m.keys[:i], m.keys[i+1:]...)
			if m.store != nil && k.Fingerprint != "" && !fingerprintInUse(m.keys, k.Fingerprint) {
				_ = storage.Delete(m.store, k.Fingerprint)
			}
			break
		}
	}
	m = m.reaudit()
	m, cmd := m.setStatus(statusSuccess, "key deleted")
	return m, tea.Batch(cmd, m.saveStore(), navigate(ScreenKeys))
}

func (m Model) keysReloaded(msg keysReloadedMsg) (Model, tea.Cmd) {
	if msg.err != nil {
		// Keep the current keys, config and report rather than wiping the list;
		// the bad dir is not persisted.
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
	// The rebuilt screens have height 0 until propagateSize; their row windows
	// would clamp to a single line until the next navigation.
	return m.propagateSize(), m.savePrefs()
}

func (m Model) khForgot(msg khForgotMsg) (Model, tea.Cmd) {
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
}

func (m Model) backupResult(msg backupResultMsg) (Model, tea.Cmd) {
	m.backupView, _ = m.backupView.update(msg)
	if msg.err != nil {
		return m.setStatus(statusError, msg.err.Error())
	}
	m, cmd := m.setStatus(statusSuccess, msg.msg)
	if !msg.restored {
		return m, cmd
	}
	// Restore overwrote metadata.age on disk. Without a reload the restored
	// tags and notes stay invisible and the next Save writes the stale store
	// over them.
	if m.identity != nil {
		s, err := storage.Load(m.vaultDir, m.identity)
		if err != nil {
			// With no store nothing is saved, so the stale copy cannot
			// overwrite the restored file.
			m.store = nil
			m, cmd = m.setStatus(statusError,
				"restored, but the metadata could not be reloaded (restart keyward): "+err.Error())
		} else {
			m.store = &s
		}
	}
	return m, tea.Batch(cmd, m.reloadKeys())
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
			m.keyDetail = m.detailFor(m.keys[msg.keyIndex])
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
		m.backupView.configUnsaved = m.cfg != nil && m.cfg.Modified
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
	m.backupView = m.backupView.syncScroll()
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
	// The same rows View leaves for the body.
	avail := m.height - 3 - lipgloss.Height(m.titleBar()) - lipgloss.Height(m.statusBar()) - m.messageHeight()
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
	if m.quitPending {
		hints = "q / ctrl+c  quit without saving  ·  any other key  stay"
	}
	// While a question waits in the message area, its answer keys are these
	// hints: show them in the question's yellow so the two read together.
	style := statusBarStyle
	if m.prompt() != "" {
		style = warnMsgStyle
	}
	// One column of gutter so the hints don't touch the frame; cut rather than
	// let a long hint line push the frame wider than the window.
	return sep + "\n" + style.Render(fitRight(" "+fitHints(hints, w-1), w))
}

// fitHints makes a hint line fit w columns. It gives way in steps until the
// line fits: the "switch screens" hint the tab bar makes obvious, then the wide
// spacing, then the arrow keys, so the keys only this screen has stay readable.
func fitHints(h string, w int) string {
	parts := strings.Split(h, "  ·  ")
	join := func(sep string) string { return strings.Join(parts, sep) }
	if lipgloss.Width(h) <= w {
		return h
	}
	parts = slices.DeleteFunc(parts, func(p string) bool { return strings.HasPrefix(p, "tab") })
	if h = join("  ·  "); lipgloss.Width(h) <= w {
		return h
	}
	for i, p := range parts {
		parts[i] = strings.Join(strings.Fields(p), " ")
	}
	if h = join(" · "); lipgloss.Width(h) <= w {
		return h
	}
	parts = slices.DeleteFunc(parts, func(p string) bool { return strings.HasPrefix(p, "↑/↓") })
	return join(" · ")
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
		return "↑/↓ navigate  ·  c  copy path  ·  esc  back  ·  " + nav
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

// withKey returns ks with k in the place keys.Parse would list it, replacing
// the entry for the same file (a forced import) instead of listing it twice.
func withKey(ks []keys.Key, k keys.Key) []keys.Key {
	out := slices.Clone(ks)
	path := k.IdentityPath()
	for i := range out {
		if out[i].IdentityPath() == path {
			out[i] = k
			return out
		}
	}
	i, _ := slices.BinarySearchFunc(out, path, func(e keys.Key, p string) int {
		return strings.Compare(e.IdentityPath(), p)
	})
	return slices.Insert(out, i, k)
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
