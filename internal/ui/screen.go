package ui

import (
	"filippo.io/age"
	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/knownhosts"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// screen is a tab's content, or a layer on top of it (key details, a form).
// Each screen file implements it; the root model routes messages to the
// screen on top of the active tab and draws the frame around its view. A
// screen asks the root for everything else through the commands below:
// pushLayer, popLayer, askConfirm, runBusy, showStatus, copyMsg.
type screen interface {
	// setSize gives the screen the size of the body it draws in.
	setSize(width, height int) screen
	// handle takes a message. Keys reach it only while no root-level layer (a
	// question, a running operation, the help) has them.
	handle(msg tea.Msg) (screen, tea.Cmd)
	// view draws the body within the size setSize gave.
	view() string
	// bindings are the keys the screen offers right now, most important first:
	// the hints bar shows as many as fit, the ? help shows them all.
	bindings() []key.Binding
	// capturing reports whether the screen's own input takes every key, so
	// tab, the digits, q and ? are typed instead of acted on.
	capturing() bool
	// inputLine is a field shown at the bottom of the message area, or "".
	inputLine(width int) string
	// summary is the text at the right end of the header, or "".
	summary() string
	// refresh gives the screen the data as it is now, after anything changed.
	refresh(d *appData) screen
}

// fieldErrorTaker is a screen with a form. An operation failure the root
// receives as errMsg that names a field (app.FieldOf) goes to the screen on
// top when it takes it, to show under that field instead of in the message
// area. ok reports whether the screen has such a field.
type fieldErrorTaker interface {
	fieldError(field app.Field, err error) (s screen, ok bool)
}

// helpBinder is a screen whose ? help lists more keys than its hints, such
// as the movement keys every list has.
type helpBinder interface {
	helpBindings() []key.Binding
}

// appData is what the screens show. The root model owns it and gives it to
// every screen through refresh whenever it changes; screens read it and never
// change it, they send a message instead.
type appData struct {
	sshDir, vaultDir, masterKeyPath, historyDir string

	keys          []keys.Key
	cfg           *config.Config
	cfgErr        error          // a config exists but cannot be read: do not offer to create one
	cfgStats      *app.StatCache // file checks already made for cfg, nil when none were
	report        audit.AuditReport
	knownHosts    []knownhosts.Entry
	knownHostsErr error
	backups       []app.Backup

	store    *storage.Store
	identity age.Identity
	agent    app.Agent
	clip     app.ClipboardKind
}

// pushMsg asks the root to put a layer on top of the active tab.
type pushMsg struct{ layer screen }

// popMsg asks the root to close the layer on top of the active tab.
type popMsg struct{}

func pushLayer(s screen) tea.Cmd { return func() tea.Msg { return pushMsg{s} } }

func popLayer() tea.Cmd { return func() tea.Msg { return popMsg{} } }

// openKeyMsg asks the root to show a key's details on the SSH Keys tab, in
// place of whatever was open there: another tab saying "show me that key".
type openKeyMsg struct{ key keys.Key }

func openKey(k keys.Key) tea.Cmd { return func() tea.Msg { return openKeyMsg{k} } }

// confirmMsg asks the root to put a question to the user: y runs onYes,
// n or esc runs onNo (nil drops the question), any other key does nothing.
type confirmMsg struct {
	question string
	yes      string // what y does, for the hint: "delete"
	onYes    tea.Cmd
	no       string // what n does; "" reads as "cancel"
	onNo     tea.Cmd
}

// choice reports a question from askChoice: its n does something, so esc
// alone cancels.
func (c confirmMsg) choice() bool { return c.no != "" }

// answerKeys are the hints that answer the question.
func (c confirmMsg) answerKeys() []key.Binding {
	if c.choice() {
		return []key.Binding{kit.KeyYes.Bind(c.yes), kit.KeyN.Bind(c.no), kit.KeyBack.Bind("cancel")}
	}
	return []key.Binding{kit.KeyYes.Bind(c.yes), kit.KeyNo.Bind("cancel")}
}

// askConfirm puts a yes/no question in the message area; n only closes it.
func askConfirm(question, yes string, onYes tea.Cmd) tea.Cmd {
	return func() tea.Msg { return confirmMsg{question: question, yes: yes, onYes: onYes} }
}

// askChoice puts a question whose n also does something: "save the config
// first?" where n goes ahead without saving, and esc cancels both.
func askChoice(question, yes string, onYes tea.Cmd, no string, onNo tea.Cmd) tea.Cmd {
	return func() tea.Msg {
		return confirmMsg{question: question, yes: yes, onYes: onYes, no: no, onNo: onNo}
	}
}

// saveConfigMsg asks the root to write the config editor's edits to disk and
// then run then; every save, from the Config tab or before a backup, goes
// through it. Nothing to save runs then at once.
type saveConfigMsg struct {
	then      tea.Cmd
	overwrite bool // write over a file that changed on disk since it was read
}

func saveConfigThen(then tea.Cmd) tea.Cmd {
	return func() tea.Msg { return saveConfigMsg{then: then} }
}

// busyMsg starts an operation the user waits for: label shows next to a
// spinner and keys are ignored until it ends.
type busyMsg struct {
	label string
	token int
}

// busyDoneMsg ends the operation and carries its result.
type busyDoneMsg struct {
	token  int
	result tea.Msg
}

var busyTokens int

// runBusy runs cmd as an operation the user waits for, with label ("creating
// backup") beside a spinner. cmd's message reaches the root when it is done.
func runBusy(label string, cmd tea.Cmd) tea.Cmd {
	busyTokens++
	token := busyTokens
	return tea.Sequence(
		func() tea.Msg { return busyMsg{label: label, token: token} },
		func() tea.Msg { return busyDoneMsg{token: token, result: cmd()} },
	)
}
