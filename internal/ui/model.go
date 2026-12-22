// Package ui implements the TUI for Keyward using Bubble Tea.
package ui

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/knownhosts"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// Screen identifies a tab, or one of the two screens shown before the vault
// is open.
type Screen int

const (
	ScreenSetup      Screen = iota // first run: create the master password
	ScreenUnlock                   // later runs: enter the master password
	ScreenKeys                     // the key list; key details and the key forms are layers on it
	ScreenAudit                    // audit findings
	ScreenConfig                   // ssh config editor
	ScreenKnownHosts               // known_hosts viewer
	ScreenBackup                   // backups and restore
	ScreenSettings                 // master password, SSH directory, theme
)

// The smallest terminal keyward draws in; below it a notice asks for more room.
const (
	minWidth  = 80
	minHeight = 24
)

// Model is the root Bubble Tea model. It owns the data, routes every message
// to the screen on top of the active tab and draws the frame around it; the
// question, the running operation and the help are its own layers above all
// screens.
type Model struct {
	active Screen
	width  int
	height int

	// paths
	sshDir        string
	vaultDir      string
	masterKeyPath string

	// data
	keys              []keys.Key
	identity          age.Identity
	store             *storage.Store
	cfg               *config.Config
	cfgErr            error
	cfgStats          *app.StatCache
	report            audit.AuditReport
	knownHostsEntries []knownhosts.Entry
	knownHostsErr     error
	backups           []app.Backup

	// screens shown before the vault is open
	setupView  setupModel
	unlockView unlockModel

	// tabs: they live for the whole session, so a cursor or a filter is still
	// there when the user comes back
	keyList      keyListModel
	auditView    auditModel
	cfgEditor    configModel
	knownHosts   knownHostsModel
	backupView   backupModel
	settingsView settingsModel

	// layers on top of a tab, innermost last (key details, then a key form)
	layers map[Screen][]screen

	// root-level layers: a question, a running operation, the help
	confirm   *confirmMsg
	quitAsked bool // the question is "quit without saving?"
	busy      string
	busyToken int
	spinner   spinner.Model
	helpOpen  bool

	consoleHost bool // see OnConsoleHost

	// fingerprints currently loaded in the ssh-agent (empty if none/no agent)
	agentLoaded map[string]bool
	agent       app.Agent

	clip app.Clipboard

	// message shown in the area above the hints; statusToken guards the fade
	// timer so a stale tick can't clear a newer message early.
	status      statusMsg
	statusToken int

	// saver orders background metadata saves; a pointer so every copy of the
	// value-typed Model shares it.
	saver *app.MetaSaver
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
	applyTheme(kit.Named(app.LoadPrefs(vaultDir).Theme))

	m := Model{
		keys:          k,
		cfg:           cfg,
		report:        report,
		sshDir:        sshDir,
		vaultDir:      vaultDir,
		masterKeyPath: masterKeyPath,
		saver:         &app.MetaSaver{},
		clip:          app.NewClipboard(os.Stderr),
		spinner:       newSpinner(),
	}
	if !app.VaultExists(masterKeyPath) {
		m.active = ScreenSetup
		m.setupView = newSetupModel(vaultDir, masterKeyPath)
	} else {
		m.active = ScreenUnlock
		m.unlockView = newUnlockModel(vaultDir, masterKeyPath)
	}
	m.keyList = newKeyListModel(k, report.Results, sshDir)
	m.auditView = newAuditModel(report)
	m.cfgEditor = newConfigModel(cfg, sshDir, storage.ConfigHistoryDir(vaultDir))
	m.knownHosts = newKnownHostsModel(nil, sshDir, app.KnownHostsPath(sshDir))
	m.backupView = newBackupModel(sshDir, vaultDir, nil)
	m.settingsView = newSettingsModel(masterKeyPath, sshDir, vaultDir)
	return m
}

// OnConsoleHost adapts m to the classic Windows console (app.ConsoleHost):
// every frame goes through kit.ConsoleSafe and the spinner is drawn in ASCII.
func (m Model) OnConsoleHost() Model {
	m.consoleHost = true
	m.spinner.Spinner = spinner.Spinner{Frames: []string{"| ", "/ ", "- ", "\\ "}, FPS: spinner.Dot.FPS}
	return m
}

func newSpinner() spinner.Model {
	s := spinner.New()
	s.Spinner = spinner.Dot
	s.Style = spinnerStyle
	return s
}

// --- messages ---

// navigateMsg switches to another tab.
type navigateMsg struct{ to Screen }

// errMsg delivers a non-fatal error to the message area.
type errMsg struct{ err error }

// reloadMsg asks the root to read the data again, after a screen changed
// something on disk.
type reloadMsg struct{}

func reloadCmd() tea.Cmd { return func() tea.Msg { return reloadMsg{} } }

// keysReloadedMsg carries a fresh snapshot of sshDir. err is non-nil when the
// scan failed, and the previous data must be kept.
type keysReloadedMsg struct {
	sshDir string
	snap   app.Snapshot
	err    error
}

// keyGeneratedMsg is emitted when a new key has been created.
type keyGeneratedMsg struct{ key keys.Key }

// keyImportedMsg is emitted after an external key is copied into the SSH dir.
type keyImportedMsg struct{ key keys.Key }

// importKeyCmd imports the private key at path into sshDir with secure perms,
// over a key of the same name when force is set.
func importKeyCmd(sshDir, path string, force bool) tea.Cmd {
	return func() tea.Msg {
		k, err := app.ImportKey(sshDir, path, force)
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

// tabScreens is the order of the tabs in the header.
var tabScreens = []Screen{
	ScreenKeys,
	ScreenAudit,
	ScreenConfig,
	ScreenKnownHosts,
	ScreenBackup,
	ScreenSettings,
}

var tabLabels = map[Screen]string{
	ScreenKeys:       "SSH Keys",
	ScreenAudit:      "Audit",
	ScreenConfig:     "Config",
	ScreenKnownHosts: "Known Hosts",
	ScreenBackup:     "Backup",
	ScreenSettings:   "Settings",
}

// tabIndex returns the position of the active tab in tabScreens.
func (m Model) tabIndex() int { return max(slices.Index(tabScreens, m.active), 0) }

func (m Model) nextTab() tea.Cmd {
	return navigate(tabScreens[(m.tabIndex()+1)%len(tabScreens)])
}

func (m Model) prevTab() tea.Cmd {
	return navigate(tabScreens[(m.tabIndex()-1+len(tabScreens))%len(tabScreens)])
}

// isTab reports whether s is one of the tabs (not a pre-unlock screen).
func isTab(s Screen) bool { return slices.Contains(tabScreens, s) }

// --- screens and layers ---

// tabScreen is the screen at the bottom of tab s.
func (m Model) tabScreen(s Screen) screen {
	switch s {
	case ScreenKeys:
		return m.keyList
	case ScreenAudit:
		return m.auditView
	case ScreenConfig:
		return m.cfgEditor
	case ScreenKnownHosts:
		return m.knownHosts
	case ScreenBackup:
		return m.backupView
	case ScreenSettings:
		return m.settingsView
	}
	return nil
}

// withTabScreen stores sc as the screen at the bottom of tab s. A tab's
// screen keeps its type, so the assertion holds.
func (m Model) withTabScreen(s Screen, sc screen) Model {
	switch s {
	case ScreenKeys:
		m.keyList = sc.(keyListModel)
	case ScreenAudit:
		m.auditView = sc.(auditModel)
	case ScreenConfig:
		m.cfgEditor = sc.(configModel)
	case ScreenKnownHosts:
		m.knownHosts = sc.(knownHostsModel)
	case ScreenBackup:
		m.backupView = sc.(backupModel)
	case ScreenSettings:
		m.settingsView = sc.(settingsModel)
	}
	return m
}

// top is the screen the user is looking at: the innermost layer of the active
// tab, or the tab's own screen.
func (m Model) top() screen {
	if l := m.layers[m.active]; len(l) > 0 {
		return l[len(l)-1]
	}
	return m.tabScreen(m.active)
}

// withTop stores sc in top's place.
func (m Model) withTop(sc screen) Model {
	if l := m.layers[m.active]; len(l) > 0 {
		m.layers = maps.Clone(m.layers)
		l = slices.Clone(l)
		l[len(l)-1] = sc
		m.layers[m.active] = l
		return m
	}
	return m.withTabScreen(m.active, sc)
}

func (m Model) push(s Screen, sc screen) Model {
	m.layers = maps.Clone(m.layers)
	if m.layers == nil {
		m.layers = map[Screen][]screen{}
	}
	m.layers[s] = append(slices.Clone(m.layers[s]), sc.refresh(m.data()))
	return m.propagateSize()
}

func (m Model) pop(s Screen) Model {
	if l := m.layers[s]; len(l) > 0 {
		m.layers = maps.Clone(m.layers)
		m.layers[s] = slices.Clone(l[:len(l)-1])
	}
	return m.propagateSize()
}

// popIf closes the innermost layer of tab s when gone reports it should go.
func (m Model) popIf(s Screen, gone func(screen) bool) Model {
	if l := m.layers[s]; len(l) > 0 && gone(l[len(l)-1]) {
		return m.pop(s)
	}
	return m
}

// eachScreen applies fn to every tab screen and layer.
func (m Model) eachScreen(fn func(screen) screen) Model {
	for _, s := range tabScreens {
		m = m.withTabScreen(s, fn(m.tabScreen(s)))
	}
	if len(m.layers) > 0 {
		next := make(map[Screen][]screen, len(m.layers))
		for s, l := range m.layers {
			l = slices.Clone(l)
			for i := range l {
				l[i] = fn(l[i])
			}
			next[s] = l
		}
		m.layers = next
	}
	return m
}

// data is what the screens are given in refresh.
func (m Model) data() *appData {
	return &appData{
		sshDir:        m.sshDir,
		vaultDir:      m.vaultDir,
		masterKeyPath: m.masterKeyPath,
		historyDir:    storage.ConfigHistoryDir(m.vaultDir),
		keys:          m.keys,
		cfg:           m.cfg,
		cfgErr:        m.cfgErr,
		cfgStats:      m.cfgStats,
		report:        m.report,
		knownHosts:    m.knownHostsEntries,
		knownHostsErr: m.knownHostsErr,
		backups:       m.backups,
		store:         m.store,
		identity:      m.identity,
		agent:         m.agent,
		clip:          m.clip.Kind(),
	}
}

// refreshAll gives every screen the current data.
func (m Model) refreshAll() Model {
	d := m.data()
	return m.eachScreen(func(s screen) screen { return s.refresh(d) }).propagateSize()
}

// --- Bubble Tea interface ---

// Init satisfies tea.Model.
func (m Model) Init() tea.Cmd { return refreshAgentCmd() }

// agentLoadedMsg carries what the ssh-agent offers and the fingerprints it has.
type agentLoadedMsg struct{ agent app.Agent }

// agentAddedMsg is emitted after a key is loaded into the ssh-agent.
type agentAddedMsg struct{}

// refreshAgentCmd asks the ssh-agent for its loaded fingerprints. A missing
// agent is not an error; it just yields an empty set.
func refreshAgentCmd() tea.Cmd {
	return func() tea.Msg { return agentLoadedMsg{agent: app.AgentState()} }
}

// addToAgentCmd loads key into the ssh-agent, decrypting with passphrase if set.
func addToAgentCmd(key keys.Key, passphrase []byte) tea.Cmd {
	return func() tea.Msg {
		if err := app.AddToAgent(key, passphrase); err != nil {
			return errMsg{err}
		}
		return agentAddedMsg{}
	}
}

// copyMsg asks the root model to put text on the clipboard; what names the
// text in the result ("public key", "path"). err is set when the text could
// not be read.
type copyMsg struct {
	text, what string
	err        error
}

// copyCmd puts text on the clipboard off the event loop.
func (m Model) copyCmd(msg copyMsg) tea.Cmd {
	clip := m.clip
	return func() tea.Msg {
		if msg.err != nil {
			return errMsg{fmt.Errorf("cannot copy the %s: %w", msg.what, msg.err)}
		}
		kind, err := clip.Copy(msg.text)
		if err != nil {
			return errMsg{fmt.Errorf("cannot copy the %s: %w", msg.what, err)}
		}
		text := msg.what + " copied to clipboard"
		if kind == app.ClipboardTerminal {
			text = msg.what + " sent to the terminal to copy (OSC 52, some terminals ignore it)"
		}
		return statusMsg{level: statusSuccess, text: text}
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
		return m.key(msg)

	case spinner.TickMsg:
		if msg.ID == m.spinner.ID() {
			if m.busy == "" {
				return m, nil
			}
			var cmd tea.Cmd
			m.spinner, cmd = m.spinner.Update(msg)
			return m, cmd
		}

	case confirmMsg:
		m.confirm, m.quitAsked = &msg, false
		return m.propagateSize(), nil

	case busyMsg:
		m.busy, m.busyToken = msg.label, msg.token
		m = m.propagateSize()
		return m, m.spinner.Tick

	case busyDoneMsg:
		if msg.token == m.busyToken {
			m.busy = ""
			m = m.propagateSize()
		}
		if msg.result == nil {
			return m, nil
		}
		return m.Update(msg.result)

	case pushMsg:
		if !isTab(m.active) {
			return m, nil
		}
		return m.push(m.active, msg.layer), nil

	case popMsg:
		return m.pop(m.active), nil

	case openKeyMsg:
		m, cmd := m.navigate(navigateMsg{to: ScreenKeys})
		m.layers = maps.Clone(m.layers)
		delete(m.layers, ScreenKeys)
		return m.push(ScreenKeys, newKeyDetailModel(msg.key, nil, nil)), cmd

	case quitMsg:
		return m.quit()

	case reloadMsg:
		return m, m.reloadKeys()

	case vaultReadyMsg:
		s := msg.store
		m.identity = msg.identity
		m.store = &s
		m = m.refreshAll()
		if msg.setAside != "" {
			return m, tea.Sequence(navigate(ScreenKeys), showStatus(statusError,
				"the metadata file was damaged and is kept as "+filepath.Base(msg.setAside)+
					"; tags and notes start empty. A backup on the Backup screen can bring them back"))
		}
		return m, navigate(ScreenKeys)

	case navigateMsg:
		return m.navigate(msg)

	case errMsg:
		if field, ok := app.FieldOf(msg.err); ok && isTab(m.active) {
			if fe, ok := m.top().(fieldErrorTaker); ok {
				if sc, took := fe.fieldError(field, msg.err); took {
					return m.withTop(sc).propagateSize(), nil
				}
			}
		}
		return m.setStatus(statusError, msg.err.Error())

	case statusMsg:
		return m.setStatus(msg.level, msg.text)

	case clearStatusMsg:
		if msg.token == m.statusToken && m.status.level != statusError {
			m = m.clearStatus()
		}
		return m, nil

	case agentLoadedMsg:
		m.agent = msg.agent
		m.agentLoaded = msg.agent.Loaded
		return m.refreshAll(), nil

	case agentAddedMsg:
		m = m.popIf(m.active, func(s screen) bool { _, ok := s.(agentForm); return ok })
		m, cmd := m.setStatus(statusSuccess, "added to ssh-agent")
		return m, tea.Batch(cmd, refreshAgentCmd())

	case copyMsg:
		// No way to copy is a fact of this terminal, not a failure: every
		// screen gets the same notice, whether or not it checked first.
		if m.clip.Kind() == app.ClipboardNone && msg.err == nil {
			return m.setStatus(statusNotice, app.ErrNoClipboard.Error())
		}
		return m, m.copyCmd(msg)

	case keyGeneratedMsg:
		return m.keyGenerated(msg)

	case keyImportedMsg:
		m.keys = withKey(m.keys, msg.key)
		m = m.refreshAll()
		m, cmd := m.setStatus(statusSuccess, "imported "+kit.DisplayPath(msg.key.PrivateKeyPath))
		return m, tea.Batch(cmd, m.trackNewKey(msg.key), m.reloadKeys())

	case keyRotatedMsg:
		return m.keyRotated(msg)

	case keyMetaUpdatedMsg:
		return m.keyMetaUpdated(msg)

	case keyDeletedMsg:
		return m.keyDeleted(msg)

	case configCreatedMsg:
		m.cfg = msg.cfg
		return m.refreshAll(), nil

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

	case saveConfigMsg:
		return m, m.saveConfig(msg)

	case configWrittenMsg:
		return m.configWritten(msg)
	}

	return m.updateTop(msg)
}

// key handles a key press: the root-level layers take it first, then the
// keys that work everywhere, then the screen on top.
func (m Model) key(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if kit.KeyForceQuit.Is(msg) {
		if m.quitAsked {
			return m, tea.Quit
		}
		return m.quit()
	}
	// Below the minimum a question waits unseen, so nothing may answer it;
	// above, it comes first: ctrl+c can open one over a running operation.
	switch {
	case m.tooSmall():
		if kit.KeyQuit.Is(msg) && m.quitsOnQ() {
			return m, tea.Quit
		}
		return m, nil
	case m.confirm != nil:
		switch {
		case kit.KeyYes.Is(msg):
			cmd := m.confirm.onYes
			m.confirm, m.quitAsked = nil, false
			return m.propagateSize(), cmd
		case m.confirm.choice() && kit.KeyBack.Is(msg):
			m.confirm, m.quitAsked = nil, false
			return m.propagateSize(), nil
		case kit.KeyNo.Is(msg):
			cmd := m.confirm.onNo
			m.confirm, m.quitAsked = nil, false
			return m.propagateSize(), cmd
		}
		return m, nil
	case m.busy != "":
		return m, nil
	case m.helpOpen:
		if kit.KeyBack.Is(msg) || kit.KeyHelp.Is(msg) {
			m.helpOpen = false
		}
		return m, nil
	}
	if !isTab(m.active) {
		return m.updateTop(msg)
	}
	if !m.top().capturing() {
		switch {
		case kit.KeyNextTab.Is(msg):
			return m, m.nextTab()
		case kit.KeyPrevTab.Is(msg):
			return m, m.prevTab()
		case kit.KeyJump.Is(msg):
			return m, navigate(tabScreens[int(msg.String()[0]-'1')])
		case kit.KeyQuit.Is(msg):
			return m.quit()
		case kit.KeyHelp.Is(msg):
			m.helpOpen = true
			return m, nil
		}
	}
	return m.updateTop(msg)
}

// quitMsg asks the root model to quit; a screen sends it instead of tea.Quit so
// unsaved config edits are asked about first.
type quitMsg struct{}

// quit exits, or first asks when the config editor holds unsaved edits.
// quitsOnQ reports whether q would quit at once, with nothing to ask and no
// operation running.
func (m Model) quitsOnQ() bool {
	return m.confirm == nil && m.busy == "" && (m.cfg == nil || !m.cfg.Modified)
}

func (m Model) quit() (Model, tea.Cmd) {
	if m.cfg == nil || !m.cfg.Modified {
		return m, tea.Quit
	}
	m.confirm = &confirmMsg{
		question: "the config has unsaved changes. Quit without saving them?",
		yes:      "quit",
		onYes:    tea.Quit,
	}
	m.quitAsked = true
	return m.propagateSize(), nil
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
		return m.setStatus(statusNotice, fmt.Sprintf(
			"key saved to %s (outside the SSH dir, so not shown in the list)", kit.DisplayPath(msg.key.PrivateKeyPath)))
	}
	m.keys = withKey(m.keys, msg.key)
	m = m.refreshAll()
	m, cmd := m.setStatus(statusSuccess, "generated "+kit.DisplayPath(msg.key.PrivateKeyPath))
	return m, tea.Batch(cmd, m.trackNewKey(msg.key), m.reloadKeys())
}

func (m Model) keyRotated(msg keyRotatedMsg) (Model, tea.Cmd) {
	for i, k := range m.keys {
		if k.PrivateKeyPath == msg.oldPath {
			m.keys = slices.Clone(m.keys)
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
	m = m.refreshAll()
	text := "key rotated"
	if msg.bakPath != "" {
		text += "; the old pair is kept as " + filepath.Base(msg.bakPath) + " and .pub.bak"
	}
	m, cmd := m.setStatus(statusSuccess, text)
	return m, tea.Batch(cmd, m.saveStore(), m.reloadKeys())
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
	return m.refreshAll(), m.saveStore()
}

func (m Model) keyDeleted(msg keyDeletedMsg) (Model, tea.Cmd) {
	for i, k := range m.keys {
		if k.IdentityPath() == msg.path {
			m.keys = slices.Delete(slices.Clone(m.keys), i, i+1)
			if m.store != nil && k.Fingerprint != "" && !fingerprintInUse(m.keys, k.Fingerprint) {
				_ = storage.Delete(m.store, k.Fingerprint)
			}
			break
		}
	}
	m = m.popIf(ScreenKeys, func(s screen) bool {
		d, ok := s.(keyDetailModel)
		return ok && d.key.IdentityPath() == msg.path
	})
	m = m.refreshAll()
	m, cmd := m.setStatus(statusSuccess, "key deleted")
	return m, tea.Batch(cmd, m.saveStore(), m.reloadKeys())
}

func (m Model) keysReloaded(msg keysReloadedMsg) (Model, tea.Cmd) {
	if msg.err != nil {
		// Keep the current keys, config and report rather than wiping the list;
		// the bad dir is not persisted.
		return m.setStatus(statusError, fmt.Sprintf("cannot use %s: %v", kit.DisplayPath(msg.sshDir), msg.err))
	}
	sameDir := msg.sshDir == m.sshDir
	if !sameDir {
		m = m.clearError()
	}
	m.sshDir = msg.sshDir
	m.keys = msg.snap.Keys
	m.report = msg.snap.Report
	m.knownHostsEntries, m.knownHostsErr = msg.snap.KnownHosts, msg.snap.KnownHostsErr
	m.backups = msg.snap.Backups
	// Unsaved edits in the config editor live in m.cfg; a reload must not
	// replace them with the file on disk.
	if !sameDir || m.cfg == nil || !m.cfg.Modified {
		m.cfg = msg.snap.Config // nil if there is no config in the SSH dir
		m.cfgStats = msg.snap.ConfigStats
	}
	m.cfgErr = msg.snap.ConfigErr
	m = m.refreshAll()
	var cmds []tea.Cmd
	if !sameDir {
		cmds = append(cmds, m.savePrefs())
	}
	if m.knownHostsErr != nil && m.active == ScreenKnownHosts {
		next, cmd := m.setStatus(statusError, m.knownHostsErr.Error())
		m, cmds = next, append(cmds, cmd)
	}
	return m, tea.Batch(cmds...)
}

func (m Model) khForgot(msg khForgotMsg) (Model, tea.Cmd) {
	if msg.err != nil {
		m, cmd := m.setStatus(statusError, fmt.Sprintf("%s not forgotten: %v; the list was reloaded", msg.host, msg.err))
		return m, tea.Batch(cmd, m.reloadKeys())
	}
	m, cmd := m.setStatus(statusSuccess, "forgot "+msg.host)
	return m, tea.Batch(cmd, m.reloadKeys())
}

func (m Model) backupResult(msg backupResultMsg) (Model, tea.Cmd) {
	if msg.err != nil {
		return m.setStatus(statusError, msg.err.Error())
	}
	m, cmd := m.setStatus(statusSuccess, msg.msg)
	if !msg.restored {
		return m, tea.Batch(cmd, m.reloadKeys())
	}
	// The restore question warned that unsaved config edits are lost: they
	// were made against the file the restore replaced.
	m.cfg = nil
	// Restore overwrote metadata.age on disk. Without a reload the restored
	// tags and notes stay invisible and the next Save writes the stale store
	// over them.
	if m.identity != nil {
		s, err := app.ReloadStore(m.vaultDir, m.identity)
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

// configWrittenMsg carries the outcome of saveConfig back to the root.
type configWrittenMsg struct {
	cfg   *config.Config // the editor's config the save started from
	saved *config.Config // the copy that was written
	err   error
	then  tea.Cmd
}

// saveConfig writes a copy of the editor's config: the screens keep reading
// the original while the save runs, and Save sets Modified and Original on
// what it writes. Keys wait until it is done, so the blocks both share do not
// change meanwhile.
func (m Model) saveConfig(msg saveConfigMsg) tea.Cmd {
	if m.cfg == nil || !m.cfg.Modified {
		return msg.then
	}
	cfg, dir, snap := m.cfg, storage.ConfigHistoryDir(m.vaultDir), *m.cfg
	return runBusy("saving the config", func() tea.Msg {
		return configWrittenMsg{cfg: cfg, saved: &snap, err: app.SaveConfig(&snap, dir, msg.overwrite), then: msg.then}
	})
}

// configWritten reports a save and runs what waited for it. A file changed on
// disk since it was loaded is written over only after the user says so; n
// keeps the file and goes on without the edits.
func (m Model) configWritten(msg configWrittenMsg) (Model, tea.Cmd) {
	if msg.cfg != m.cfg {
		return m, msg.then
	}
	switch {
	case errors.Is(msg.err, config.ErrChangedOnDisk):
		return m, askChoice("the config changed on disk since it was loaded: overwrite it with the editor's version?",
			"overwrite", func() tea.Msg { return saveConfigMsg{then: msg.then, overwrite: true} },
			"keep the file", msg.then)
	case msg.err != nil && !errors.Is(msg.err, config.ErrPruneFailed):
		return m.setStatus(statusError, "config not saved: "+msg.err.Error())
	}
	m.cfg.Modified, m.cfg.Original = msg.saved.Modified, msg.saved.Original
	text, level := "config saved", statusSuccess
	if msg.err != nil {
		text = "config saved, but old config backups could not be removed: " +
			strings.TrimPrefix(msg.err.Error(), config.ErrPruneFailed.Error()+": ")
		level = statusNotice
	}
	m, cmd := m.setStatus(level, text)
	return m, tea.Batch(cmd, m.reloadKeys(), msg.then)
}

// --- navigation ---

func (m Model) navigate(msg navigateMsg) (Model, tea.Cmd) {
	// An error belongs to the screen it happened on and stays until the user
	// leaves it; timed messages run out on their own, even across a switch.
	if msg.to != m.active {
		m = m.clearError()
	}
	m.active = msg.to
	m = m.propagateSize()
	if !isTab(msg.to) {
		return m, nil
	}
	// A tab shows what is on disk now: something may have changed outside
	// keyward since it was last read.
	return m, m.reloadKeys()
}

// --- delegation ---

// updateTop gives msg to the screen the user is looking at.
func (m Model) updateTop(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch m.active {
	case ScreenSetup:
		m.setupView, cmd = m.setupView.update(msg)
	case ScreenUnlock:
		m.unlockView, cmd = m.unlockView.update(msg)
	default:
		var sc screen
		sc, cmd = m.top().handle(msg)
		m = m.withTop(sc)
	}
	// A screen may have opened or closed its input line, which resizes the
	// message area, so every screen gets its new height.
	return m.propagateSize(), cmd
}

// bodySize is the room the frame leaves for the screen on top.
func (m Model) bodySize() (width, height int) {
	return m.innerWidth(), max(m.frameRows()-chromeRows-m.messageHeight(), 1)
}

func (m Model) propagateSize() Model {
	w, h := m.bodySize()
	m.setupView.width, m.setupView.height = w, h
	m.unlockView.width, m.unlockView.height = w, h
	return m.eachScreen(func(s screen) screen { return s.setSize(w, h) })
}

// innerWidth returns the content width available inside the border frame.
func (m Model) innerWidth() int { return max(m.width-2, 0) }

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
	write := m.saver.Save(m.store, m.vaultDir, m.identity)
	return func() tea.Msg {
		if err := write(); err != nil {
			return errMsg{err}
		}
		return nil
	}
}

// savePrefs persists current preferences (SSH dir) to disk in a background command.
func (m Model) savePrefs() tea.Cmd {
	vaultDir := m.vaultDir
	sshDir := m.sshDir
	return func() tea.Msg {
		if err := app.UpdatePrefs(vaultDir, func(p *storage.Prefs) { p.SSHDir = sshDir }); err != nil {
			return errMsg{fmt.Errorf("SSH directory not saved for the next start: %w", err)}
		}
		return nil
	}
}

// reloadKeys re-reads the current SSH dir and the vault in the background.
func (m Model) reloadKeys() tea.Cmd {
	return m.reloadKeysFrom(m.sshDir)
}

// reloadKeysFrom reads sshDir (keys, config, audit, known_hosts) and the
// vault's backups in a background command. On a scan failure it returns
// keysReloadedMsg{err: ...} so the previous data stays on screen.
func (m Model) reloadKeysFrom(sshDir string) tea.Cmd {
	vaultDir := m.vaultDir
	return func() tea.Msg {
		snap, err := app.Load(sshDir, vaultDir)
		if err != nil {
			return keysReloadedMsg{sshDir: sshDir, err: err}
		}
		return keysReloadedMsg{sshDir: sshDir, snap: snap}
	}
}
