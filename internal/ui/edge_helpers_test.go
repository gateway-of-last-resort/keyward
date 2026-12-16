package ui

// Shared by the edge_*_test.go files: a world on disk, a program built over it
// the way the real one is, and the checks every frame must pass.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/crypto/ssh"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// edgeWorld is an SSH directory and a vault directory on disk.
type edgeWorld struct{ home, sshDir, vaultDir string }

// edgeNewWorld makes an empty world. sub, when not empty, is put under the
// temporary directory, so a test can make the paths long.
func edgeNewWorld(t *testing.T, sub string) edgeWorld {
	t.Helper()
	t.Setenv("SSH_AUTH_SOCK", "")
	home := t.TempDir()
	if sub != "" {
		home = filepath.Join(home, sub)
	}
	w := edgeWorld{home: home, sshDir: filepath.Join(home, ".ssh"), vaultDir: filepath.Join(home, ".keyward")}
	for _, d := range []string{w.sshDir, w.vaultDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

func (w edgeWorld) write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(w.sshDir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// key writes a real ed25519 pair named name whose public half carries comment.
func (w edgeWorld) key(t *testing.T, name, comment string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		t.Fatal(err)
	}
	w.write(t, name, string(pem.EncodeToMemory(block)))
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(sshPub)), "\n")
	if comment != "" {
		line += " " + comment
	}
	w.write(t, name+".pub", line+"\n")
}

// edgeHostKey is the public key of the known_hosts lines the tests write.
const edgeHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

// open builds the program over w the way cmd/keyward does, then delivers the
// snapshot a reload would, unlocks it with an in-memory identity and lands on
// the SSH Keys tab. meta, when not nil, is the metadata store.
func (w edgeWorld) open(t *testing.T, width, height int, meta map[string]storage.KeyMetadata) Model {
	t.Helper()
	snap, err := app.Load(w.sshDir, w.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	m := New(snap.Keys, snap.Config, snap.Report, w.sshDir, w.vaultDir)
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	m.identity = id
	if meta == nil {
		meta = map[string]storage.KeyMetadata{}
	}
	m.store = &storage.Store{Keys: meta}
	m = edgeResize(m, width, height)
	m.active = ScreenKeys
	next, _ := m.Update(keysReloadedMsg{sshDir: w.sshDir, snap: snap})
	return next.(Model).refreshAll()
}

// edgeStandard is a world with a few real keys, a config, known_hosts and
// backups: what an ordinary user has.
func edgeStandard(t *testing.T) edgeWorld {
	t.Helper()
	w := edgeNewWorld(t, "")
	w.key(t, "id_ed25519", "me@laptop")
	w.key(t, "work_key", "work")
	for i := range 6 {
		w.key(t, fmt.Sprintf("svc_%02d", i), fmt.Sprintf("svc_%02d@ci", i))
	}
	w.write(t, ".tmp-48121", "half-written\n")
	w.write(t, "config", "Host *\n    ServerAliveInterval 30\n\nHost github.com\n    User git\n"+
		"    IdentityFile "+w.sshDir+"/id_ed25519\n\nHost prod-*\n    Port 70000\n    HostName a.example\n\n"+
		"Host work\n    HostName 10.0.0.5\n    StrictHostKeyChecking maybe\n\nHost work\n    HostName 10.0.0.6\n\n"+
		"Match user git\n    IdentitiesOnly yes\n")
	var kh strings.Builder
	for i := range 30 {
		fmt.Fprintf(&kh, "host-%02d.a-rather-long-subdomain.example.com %s comment-%d\n", i, edgeHostKey, i)
	}
	fmt.Fprintf(&kh, "[gamma.example]:2222 %s\n@cert-authority *.corp %s\n@revoked old.example %s\n|1|abc=|def= %s\n",
		edgeHostKey, edgeHostKey, edgeHostKey, edgeHostKey)
	w.write(t, "known_hosts", kh.String())
	if err := writeDummyBackups(w.vaultDir+"/backups",
		"2026-01-02_00-00-00.tar.age", "2026-01-03_00-00-00.tar.age", "2026-01-04_00-00-00.tar.age"); err != nil {
		t.Fatal(err)
	}
	return w
}

// edgeStep drives a model somewhere.
type edgeStep func(t *testing.T, m Model) Model

// edgeMode is a named screen state.
type edgeMode struct {
	name string
	do   edgeStep
	// cursor is set when a list row or a form field must show where the focus is.
	cursor bool
}

func edgeOn(s Screen, keys ...string) edgeStep {
	return func(t *testing.T, m Model) Model { return edgeKeys(t, edgeGo(m, s), keys...) }
}

func edgeThen(a edgeStep, b ...edgeStep) edgeStep {
	return func(t *testing.T, m Model) Model {
		m = a(t, m)
		for _, f := range b {
			m = f(t, m)
		}
		return m
	}
}

func edgeTyped(text string) edgeStep {
	return func(t *testing.T, m Model) Model { return edgeType(t, m, text) }
}

// edgeUnsaved marks the config editor as holding edits.
func edgeUnsaved(t *testing.T, m Model) Model {
	t.Helper()
	if m.cfg == nil {
		t.Fatal("no config to mark as unsaved")
	}
	m.cfg.Modified = true
	return m.refreshAll()
}

// edgeAgentForm opens the passphrase form of the ssh-agent for the first key.
func edgeAgentForm(t *testing.T, m Model) Model {
	t.Helper()
	m.agent = app.Agent{Available: true, Loaded: map[string]bool{}}
	m.keys = slices.Clone(m.keys)
	m.keys[0].HasPassphrase = true
	m = m.refreshAll()
	m = edgeKeys(t, m, "A")
	topIs[agentForm](t, m)
	return m
}

func edgeResize(m Model, width, height int) Model {
	next, _ := m.Update(tea.WindowSizeMsg{Width: width, Height: height})
	return next.(Model)
}

// edgeGo switches to tab s without reading the disk.
func edgeGo(m Model, s Screen) Model {
	m, _ = m.navigate(navigateMsg{to: s})
	return m
}

// edgeKeys presses keys and delivers only what changes the screen at once: the
// results of disk operations are dropped. edgePress delivers them.
func edgeKeys(t *testing.T, m Model, keys ...string) Model {
	t.Helper()
	for _, key := range keys {
		next, cmd := m.Update(edgeKeyMsg(key))
		m = edgeApply(next.(Model), cmd)
	}
	return m
}

// edgePress is press without its idle wait after every key: a key is done when
// its commands have returned.
func edgePress(t *testing.T, m Model, keys ...string) Model {
	t.Helper()
	for _, key := range keys {
		next, cmd := m.Update(edgeKeyMsg(key))
		m = edgeRun(next.(Model), cmd, func(msg tea.Msg) bool {
			// A spinner tick asks for another one for ever.
			_, tick := msg.(spinner.TickMsg)
			return msg != nil && !tick
		})
	}
	return m
}

// edgeRun runs cmd and whatever follows from it, giving the program the
// messages deliver accepts.
func edgeRun(m Model, cmd tea.Cmd, deliver func(tea.Msg) bool) Model {
	// A cursor blink sleeps for half a second and changes nothing a test sees.
	if cmd == nil || strings.Contains(runtime.FuncForPC(reflect.ValueOf(cmd).Pointer()).Name(), "BlinkCmd") {
		return m
	}
	out := make(chan tea.Msg, 1)
	go func() { out <- cmd() }()
	var msg tea.Msg
	select {
	case msg = <-out:
	case <-time.After(5 * time.Second):
		return m
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, c := range batch {
			m = edgeRun(m, c, deliver)
		}
		return m
	}
	if seq, ok := sequence(msg); ok {
		for _, c := range seq {
			m = edgeRun(m, c, deliver)
		}
		return m
	}
	if !deliver(msg) {
		return m
	}
	next, c := m.Update(msg)
	return edgeRun(next.(Model), c, deliver)
}

// edgeKeyMsg is k with the keys k would type as text.
func edgeKeyMsg(s string) tea.KeyMsg {
	special := map[string]tea.KeyType{
		"pgup": tea.KeyPgUp, "pgdown": tea.KeyPgDown, "home": tea.KeyHome, "end": tea.KeyEnd,
		"delete": tea.KeyDelete, "ctrl+c": tea.KeyCtrlC, "ctrl+u": tea.KeyCtrlU, "ctrl+d": tea.KeyCtrlD,
		"ctrl+a": tea.KeyCtrlA, "ctrl+e": tea.KeyCtrlE, "ctrl+k": tea.KeyCtrlK, "ctrl+w": tea.KeyCtrlW,
		"ctrl+z": tea.KeyCtrlZ, "ctrl+l": tea.KeyCtrlL, "f1": tea.KeyF1, "insert": tea.KeyInsert,
	}
	if kt, ok := special[s]; ok {
		return tea.KeyMsg{Type: kt}
	}
	return k(s)
}

// edgePaste is a bracketed paste of s.
func edgePaste(s string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s), Paste: true}
}

// edgeApply delivers the messages applyUI does.
func edgeApply(m Model, cmd tea.Cmd) Model {
	return edgeRun(m, cmd, func(msg tea.Msg) bool {
		switch msg.(type) {
		case navigateMsg, pushMsg, popMsg, openKeyMsg, confirmMsg, statusMsg, errMsg:
			return true
		}
		return false
	})
}

// edgeType types text one rune at a time into whatever has the keys. Commands
// are dropped: a text field's only one is the cursor blink, which sleeps.
func edgeType(t *testing.T, m Model, text string) Model {
	t.Helper()
	for _, r := range text {
		next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = next.(Model)
	}
	return m
}

// edgeForm is the form that has the keys, when the screen on top is one.
func edgeForm(m Model) (kit.Form, bool) {
	switch m.active {
	case ScreenSetup:
		return m.setupView.form, true
	case ScreenUnlock:
		return m.unlockView.form, true
	}
	switch s := m.top().(type) {
	case generateModel:
		return s.form, true
	case importModel:
		return s.form, true
	case rotateFormModel:
		return s.form, true
	case metaFormModel:
		return s.form, true
	case passwordModel:
		return s.form, true
	case agentForm:
		return s.form, true
	case configModel:
		return s.form, s.adding
	}
	return kit.Form{}, false
}

var edgeButtonLabels = []string{"Generate key", "Import key", "Rotate key", "Save", "Change password",
	"Add to agent", "Add parameter", "Create vault", "Unlock"}

func edgeOnButton(m Model) bool {
	f, ok := edgeForm(m)
	if !ok {
		return false
	}
	switch f.Focused() {
	case genSubmit, importSubmit, "submit", "add":
		return true
	}
	return false
}

// edgeFocusShows reports whether the focus can be found on screen. A list row
// or a field has the accent bar; a form's button has only its fill, so a button
// with the focus must have its label on screen.
func edgeFocusShows(m Model) bool {
	if !edgeOnButton(m) {
		return strings.Contains(m.View(), "▎")
	}
	for _, l := range edgePlain(m) {
		for _, part := range strings.Split(l, "│") {
			if slices.Contains(edgeButtonLabels, strings.TrimSpace(part)) {
				return true
			}
		}
	}
	return false
}

// edgeSelected names the selected row of a list tab.
func edgeSelected(m Model) string {
	switch s := m.top().(type) {
	case keyListModel:
		key, _ := s.selected()
		return key.IdentityPath()
	case auditModel:
		r, _ := s.selected()
		return findingID(r)
	case knownHostsModel:
		e, _ := s.selected()
		return e.Raw
	case configModel:
		if s.cfg != nil && s.hasBlock() {
			return fmt.Sprintf("%d %s", s.block, s.cfg.Blocks[s.block].Pattern)
		}
	case backupModel:
		b, _ := s.selected()
		return b.Path
	case settingsModel:
		return fmt.Sprint(s.list.Cursor())
	}
	return ""
}

// edgePlain is the frame without its styling.
func edgePlain(m Model) []string { return strings.Split(stripANSI(m.View()), "\n") }

// edgeText is the frame as one string without styling or the border, with runs
// of blanks collapsed, so a wrapped sentence can be searched for.
func edgeText(m Model) string {
	lines := edgePlain(m)
	for i, l := range lines {
		lines[i] = strings.Trim(l, "│╭╮╰╯─ ")
	}
	return strings.Join(strings.Fields(strings.Join(lines, " ")), " ")
}

// edgeSqueeze drops every blank: a long path wraps inside a word.
func edgeSqueeze(s string) string { return strings.Join(strings.Fields(s), "") }

// edgeFrame returns what is wrong with the frame m draws for a terminal of the
// given size: not exactly one row shorter than the terminal, a line that is not
// exactly as wide, or a character a terminal would act on.
func edgeFrame(m Model, width, height int) []string {
	var bad []string
	lines := strings.Split(m.View(), "\n")
	fits := width >= minWidth && height >= minHeight
	switch {
	case !fits && len(lines) > height:
		bad = append(bad, fmt.Sprintf("notice has %d rows for height %d", len(lines), height))
	case fits && len(lines) != height-1:
		bad = append(bad, fmt.Sprintf("%d rows, want %d", len(lines), height-1))
	}
	for i, l := range lines {
		n := lipgloss.Width(l)
		if n > width || (fits && n != width) {
			bad = append(bad, fmt.Sprintf("row %d is %d columns, terminal %d: %q", i, n, width,
				strings.TrimSpace(stripANSI(l))))
			break
		}
	}
	for i, l := range lines {
		if strings.IndexFunc(stripANSI(l), func(r rune) bool { return r < 0x20 || (r >= 0x7f && r <= 0x9f) }) >= 0 {
			bad = append(bad, fmt.Sprintf("row %d carries a control character: %q", i, stripANSI(l)))
			break
		}
	}
	return bad
}

func edgeAssertFrame(t *testing.T, m Model, width, height int, what string) {
	t.Helper()
	for _, b := range edgeFrame(m, width, height) {
		t.Errorf("%dx%d %s: %s", width, height, what, b)
	}
}

// edgeReport is an audit report with no findings.
func edgeReport() audit.AuditReport { return audit.AuditReport{Points: 100, Grade: audit.GradeA} }
