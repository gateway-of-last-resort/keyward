package ui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/atotto/clipboard"
	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

var predefinedTags = []string{"work", "personal", "server", "deploy", "git", "backup"}

// keyDetailModel renders the detail view for a single SSH key.
type keyDetailModel struct {
	width, height int
	key           keys.Key
	findings      []audit.AuditResult
	meta          *storage.KeyMetadata
	hosts         []string // config blocks whose IdentityFile names the key
	confirmDelete bool

	// rotation form
	confirmRotate bool
	rotInputs     [3]textinput.Model // 0=comment, 1=passphrase, 2=confirm
	rotateFocus   int
	rotFormErr    string
	// rotEmptyAsked is set once the form has warned about an empty passphrase;
	// the next submit goes through.
	rotEmptyAsked bool

	// metadata edit mode
	editing   bool
	editFocus int // 0 = tags, 1 = note
	tagCursor int
	editTags  []string
	noteInput textarea.Model

	// ssh-agent
	inAgent      bool // key is currently loaded in the agent
	scroll       int  // first body row shown when the body is taller than the screen
	addingAgent  bool // passphrase prompt for "add to agent" is open
	agentPass    textinput.Model
	agentPassErr string
}

func newKeyDetailModel(k keys.Key, results []audit.AuditResult, store *storage.Store, inAgent bool) keyDetailModel {
	var findings []audit.AuditResult
	for _, r := range results {
		// Match on the key's identity (private path, or public path for a
		// public-only key) since the audit records findings under the public path
		// when there is no private key.
		if r.KeyPath == k.IdentityPath() {
			findings = append(findings, r)
		}
	}
	var meta *storage.KeyMetadata
	if store != nil && k.Fingerprint != "" {
		if m, err := storage.Get(*store, k.Fingerprint); err == nil {
			m2 := m
			meta = &m2
		}
	}
	ta := textarea.New()
	ta.Placeholder = "add a note..."
	ta.ShowLineNumbers = false
	ta.SetHeight(4)
	ta.MaxHeight = 8
	ta.CharLimit = 0
	ta.KeyMap.InsertNewline.SetEnabled(true)
	// Focus is shown by the textarea's own left strip turning mint (dim when
	// blurred), instead of a separate accent bar before the "Note" label.
	ta.FocusedStyle.Prompt = lipgloss.NewStyle().Foreground(ColorMint)
	ta.BlurredStyle.Prompt = lipgloss.NewStyle().Foreground(colorDim)
	ta.Blur()
	return keyDetailModel{key: k, findings: findings, meta: meta, noteInput: ta, inAgent: inAgent}
}

var (
	detailLabelStyle = lipgloss.NewStyle().
				Foreground(colLabel).
				Bold(true).
				Width(18)

	detailValueStyle = lipgloss.NewStyle().Foreground(colText)

	warnMsgStyle = lipgloss.NewStyle().Foreground(colYellow).Bold(true)

	tagSelectedStyle = lipgloss.NewStyle().Foreground(ColorMint).Bold(true)
	tagCursorStyle   = lipgloss.NewStyle().
				Background(ColorSelBg).
				Foreground(ColorFg).
				Bold(true).
				Padding(0, 1)
	tagActiveCursorStyle = lipgloss.NewStyle().
				Background(ColorSelBg).
				Foreground(ColorMint).
				Bold(true).
				Padding(0, 1)
	editSectionStyle = lipgloss.NewStyle().
				Foreground(ColorLavender).
				Bold(true)
)

// hints returns the context-sensitive key hints for the status bar so the
// detail screen shows one hint line (in the bar) rather than a second copy
// rendered under the form.
func (m keyDetailModel) hints() string {
	switch {
	case m.addingAgent:
		return "enter  add  ·  esc  cancel"
	case m.confirmRotate:
		return "tab / shift+tab  navigate  ·  enter  next / confirm  ·  esc  cancel"
	case m.editing:
		return "↑/↓  switch fields  ·  space  toggle tag  ·  tab  indent  ·  ctrl+s  save  ·  esc  cancel"
	case m.confirmDelete:
		return "d  confirm delete  ·  esc  cancel"
	default:
		if !m.canRotate() {
			return "c copy pubkey  ·  e edit  ·  A add to agent  ·  d delete  ·  esc back"
		}
		return "c copy pubkey  ·  e edit  ·  A add to agent  ·  r rotate  ·  d delete  ·  esc back"
	}
}

// confirmPrompt is the pending delete question, shown in the message area; the
// keys that answer it are in the hints right below.
func (m keyDetailModel) confirmPrompt() string {
	if !m.confirmDelete {
		return ""
	}
	// Name the unrecognised file: nothing else on this screen shows it, so the
	// user would not know it is about to be removed.
	what := "delete key files?"
	if m.key.UnparsedPrivatePath != "" {
		what = "delete key files, including the unrecognized " +
			safeDisplay(filepath.Base(m.key.UnparsedPrivatePath)) + "?"
	}
	return what
}

// canRotate reports whether rotation can run for this key: RotateKey needs a
// usable private file, and GenerateKeys only produces Ed25519 and RSA, so an
// ECDSA, DSA or security-key pair would fail every time.
func (m keyDetailModel) canRotate() bool {
	return m.key.PrivateKeyPath != "" && keys.Algorithm(m.key.Algorithm).IsValid()
}

func (m keyDetailModel) update(msg tea.Msg) (keyDetailModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if m.editing {
			return m.updateEdit(msg)
		}
		if m.confirmRotate {
			return m.updateRotateForm(msg)
		}
		if m.addingAgent {
			return m.updateAgentPrompt(msg)
		}
		switch msg.String() {
		case "e":
			if !m.confirmDelete && m.key.Fingerprint != "" {
				m = m.enterEditMode()
			}
		case "c":
			pubPath := m.key.PublicKeyPath
			if pubPath == "" {
				pubPath = m.key.PrivateKeyPath + ".pub"
			}
			if err := copyPubKey(pubPath); err != nil {
				return m, func() tea.Msg { return errMsg{fmt.Errorf("cannot copy the public key: %w", err)} }
			}
			return m, showStatus(statusSuccess, "public key copied to clipboard")
		case "A":
			// A public-only or unrecognised key has a fingerprint (read off the .pub)
			// but no usable private key, so the agent has nothing to load.
			if m.confirmDelete || m.key.PrivateKeyPath == "" || m.key.Fingerprint == "" || m.inAgent {
				break
			}
			if m.key.HasPassphrase {
				return m.enterAgentPrompt(), nil
			}
			return m, addToAgentCmd(m.key, nil)
		case "r":
			if !m.canRotate() {
				break
			}
			m.confirmDelete = false
			m = m.enterRotateForm()
		case "d":
			if !m.confirmDelete {
				m.confirmDelete = true
			} else {
				m.confirmDelete = false
				return m, deleteKeyCmd(m.key)
			}
		case "esc":
			if m.confirmDelete {
				m.confirmDelete = false
			} else {
				return m, navigate(ScreenKeys)
			}
		case "up", "k":
			m.scroll = max(m.scroll-1, 0)
		case "down", "j":
			m.scroll = min(m.scroll+1, m.maxScroll())
		}
	}
	return m, nil
}

// ── add-to-agent passphrase prompt ──────────────────────────────────────────

func (m keyDetailModel) enterAgentPrompt() keyDetailModel {
	pass := textinput.New()
	pass.Placeholder = "key passphrase"
	pass.Prompt = "" // focus is shown by the row's accent bar, not a "> " prompt
	pass.EchoMode = textinput.EchoPassword
	pass.EchoCharacter = '•'
	pass.Width = 40
	pass.Focus()
	m.agentPass = pass
	m.agentPassErr = ""
	m.addingAgent = true
	return m
}

func (m keyDetailModel) updateAgentPrompt(msg tea.KeyMsg) (keyDetailModel, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.addingAgent = false
		m.agentPassErr = ""
		m.agentPass.SetValue("")
		return m, nil
	case "enter":
		pass := m.agentPass.Value()
		if pass == "" {
			m.agentPassErr = "passphrase required"
			return m, nil
		}
		m.addingAgent = false
		// Drop the plaintext from the model now, as the rotation form does; the
		// command owns its own copy and zeroes it.
		m.agentPass.SetValue("")
		return m, addToAgentCmd(m.key, []byte(pass))
	}
	var cmd tea.Cmd
	m.agentPass, cmd = m.agentPass.Update(msg)
	return m, cmd
}

// ── rotation form ─────────────────────────────────────────────────────────────

func (m keyDetailModel) enterRotateForm() keyDetailModel {
	comment := textinput.New()
	comment.Placeholder = "key comment"
	comment.Prompt = "" // focus is shown by the row's accent bar, not a "> " prompt
	comment.SetValue(m.key.Comment)
	comment.Focus()
	comment.Width = 40

	pass := textinput.New()
	pass.Placeholder = "new passphrase (empty = none)"
	pass.Prompt = ""
	pass.EchoMode = textinput.EchoPassword
	pass.EchoCharacter = '•'
	pass.Width = 40

	conf := textinput.New()
	conf.Placeholder = "confirm passphrase"
	conf.Prompt = ""
	conf.EchoMode = textinput.EchoPassword
	conf.EchoCharacter = '•'
	conf.Width = 40

	m.rotInputs = [3]textinput.Model{comment, pass, conf}
	m.rotateFocus = 0
	m.rotFormErr = ""
	m.rotEmptyAsked = false
	m.confirmRotate = true
	return m
}

func (m keyDetailModel) updateRotateForm(msg tea.KeyMsg) (keyDetailModel, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.confirmRotate = false
		m.rotFormErr = ""
		return m, nil
	case "enter":
		if m.rotateFocus == 2 {
			return m.submitRotate()
		}
		m.rotInputs[m.rotateFocus].Blur()
		m.rotateFocus++
		m.rotInputs[m.rotateFocus].Focus()
		return m, nil
	case "tab":
		m.rotInputs[m.rotateFocus].Blur()
		m.rotateFocus = (m.rotateFocus + 1) % 3
		m.rotInputs[m.rotateFocus].Focus()
		return m, nil
	case "shift+tab":
		m.rotInputs[m.rotateFocus].Blur()
		m.rotateFocus = (m.rotateFocus + 2) % 3
		m.rotInputs[m.rotateFocus].Focus()
		return m, nil
	}
	var cmd tea.Cmd
	m.rotInputs[m.rotateFocus], cmd = m.rotInputs[m.rotateFocus].Update(msg)
	if m.rotEmptyAsked {
		m.rotEmptyAsked = false
		m.rotFormErr = ""
	}
	return m, cmd
}

func (m keyDetailModel) submitRotate() (keyDetailModel, tea.Cmd) {
	pass := m.rotInputs[1].Value()
	conf := m.rotInputs[2].Value()
	if pass != conf {
		m.rotFormErr = "passphrases do not match"
		m.rotInputs[1].SetValue("")
		m.rotInputs[2].SetValue("")
		m.rotInputs[m.rotateFocus].Blur()
		m.rotateFocus = 1
		m.rotInputs[1].Focus()
		return m, nil
	}
	if pass == "" && !m.rotEmptyAsked {
		m.rotEmptyAsked = true
		m.rotFormErr = "no passphrase: the new key will be stored unencrypted. Press enter again to rotate anyway"
		return m, nil
	}
	comment := m.rotInputs[0].Value()
	var oldTags []string
	var oldNote string
	if m.meta != nil {
		oldTags = m.meta.Tags
		oldNote = m.meta.Note
	}
	m.confirmRotate = false
	cmd := rotateKeyCmd(m.key, oldTags, oldNote, comment, pass)
	// Clear the passphrase fields immediately so the plaintext isn't retained
	// in the model whether the rotation later succeeds or fails.
	m.rotInputs[1].SetValue("")
	m.rotInputs[2].SetValue("")
	return m, cmd
}

// ── metadata edit mode ────────────────────────────────────────────────────────

func (m keyDetailModel) enterEditMode() keyDetailModel {
	m.editing = true
	m.editFocus = 0
	m.tagCursor = 0
	if m.meta != nil {
		m.editTags = make([]string, len(m.meta.Tags))
		copy(m.editTags, m.meta.Tags)
	} else {
		m.editTags = []string{}
	}
	note := ""
	if m.meta != nil {
		note = m.meta.Note
	}
	w := m.width - 22
	if w < 20 {
		w = 20
	}
	m.noteInput.SetWidth(w)
	m.noteInput.SetValue(note)
	m.noteInput.Blur()
	return m
}

func (m keyDetailModel) updateEdit(msg tea.KeyMsg) (keyDetailModel, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.editing = false
		m.noteInput.Blur()
		return m, nil
	case "ctrl+s":
		m.editing = false
		m.noteInput.Blur()
		return m, saveMetaCmd(m.key, m.editTags, strings.TrimSpace(m.noteInput.Value()))
	}

	if m.editFocus == 0 {
		switch msg.String() {
		case "left", "h":
			if m.tagCursor > 0 {
				m.tagCursor--
			}
		case "right", "l":
			if m.tagCursor < len(predefinedTags)-1 {
				m.tagCursor++
			}
		case " ":
			tag := predefinedTags[m.tagCursor]
			if slices.Contains(m.editTags, tag) {
				m.editTags = slices.DeleteFunc(m.editTags, func(t string) bool { return t == tag })
			} else {
				m.editTags = append(m.editTags, tag)
			}
		case "down":
			m.editFocus = 1
			return m, m.noteInput.Focus()
		}
		return m, nil
	}

	// editFocus == 1: note textarea
	if msg.String() == "up" && m.noteInput.Line() == 0 {
		m.editFocus = 0
		m.noteInput.Blur()
		return m, nil
	}

	// tab key has empty Runes in bubbletea, so insert a tab character explicitly
	if msg.String() == "tab" {
		synth := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'\t'}}
		var cmd tea.Cmd
		m.noteInput, cmd = m.noteInput.Update(synth)
		return m, cmd
	}

	var cmd tea.Cmd
	m.noteInput, cmd = m.noteInput.Update(msg)
	return m, cmd
}

func saveMetaCmd(k keys.Key, tags []string, note string) tea.Cmd {
	return func() tea.Msg {
		return keyMetaUpdatedMsg{key: k, tags: tags, note: note}
	}
}

// ── disk commands ─────────────────────────────────────────────────────────────

func copyPubKey(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return clipboard.WriteAll(pubKeyForClipboard(data))
}

// pubKeyForClipboard is the first line of a .pub file without control
// characters: pasted into a terminal, an escape sequence in the comment would
// run there just as it would on screen.
func pubKeyForClipboard(data []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(data)), "\n")
	return strings.TrimSpace(safeDisplay(line))
}

// rotateRSAMinBits is the RSA modulus size a rotation clamps up to. A key the
// audit flags as too small (e.g. 1024-bit) carried its weak BitSize straight into
// GenerateKeys, which then rejected it, so the very "rotate" fix the audit
// suggested could not run.
const rotateRSAMinBits = 4096

// rotateBitSize picks the RSA size for a rotation: it clamps a weak size up to
// rotateRSAMinBits so a flagged key rotates into a strong one, while preserving an
// already-strong size. Non-RSA algorithms ignore bit size, so the value passes
// through untouched.
func rotateBitSize(algorithm string, oldBits int) int {
	if keys.Algorithm(algorithm) == keys.AlgorithmRSA && oldBits < rotateRSAMinBits {
		return rotateRSAMinBits
	}
	return oldBits
}

func rotateKeyCmd(k keys.Key, oldTags []string, oldNote, comment, passphrase string) tea.Cmd {
	return func() tea.Msg {
		opts := keys.GenerateOptions{
			Algorithm:            keys.Algorithm(k.Algorithm),
			Filename:             filepath.Base(k.PrivateKeyPath),
			Overwrite:            true,
			BitSize:              rotateBitSize(k.Algorithm, k.BitSize),
			Comment:              comment,
			Passphrase:           []byte(passphrase),
			AllowEmptyPassphrase: passphrase == "",
		}
		newKey, bakPath, err := keys.RotateKey(k, opts)
		if err != nil {
			return errMsg{err}
		}
		return keyRotatedMsg{
			oldPath:        k.PrivateKeyPath,
			bakPath:        bakPath,
			oldFingerprint: k.Fingerprint,
			oldTags:        oldTags,
			oldNote:        oldNote,
			newKey:         newKey,
		}
	}
}

func deleteKeyCmd(k keys.Key) tea.Cmd {
	return func() tea.Msg {
		// PrivateFilePath, so an unrecognised private file is removed too rather
		// than left behind. Guard every path against being empty so a public-only
		// key never turns "" + ".bak" into a stray removal in the working directory.
		priv := k.PrivateFilePath()
		if priv != "" {
			// Abort before touching the .pub: it is what keeps the key visible to
			// keys.Parse, so a private file we failed to remove must stay findable.
			if err := os.Remove(priv); err != nil && !errors.Is(err, os.ErrNotExist) {
				return errMsg{err}
			}
			_ = os.Remove(priv + ".bak")
		}
		pubPath := k.PublicKeyPath
		if pubPath == "" && priv != "" {
			pubPath = priv + ".pub"
		}
		if pubPath != "" {
			_ = os.Remove(pubPath)
			_ = os.Remove(pubPath + ".bak")
		}
		return keyDeletedMsg{path: k.IdentityPath()}
	}
}

// ── view ──────────────────────────────────────────────────────────────────────

// view shows the part of the body that fits. An open form or prompt sits at
// the bottom, so it keeps the bottom in view; otherwise the user scrolls.
func (m keyDetailModel) view() string {
	lines := m.bodyLines()
	if m.height < 2 || len(lines) <= m.height {
		return strings.Join(lines, "\n")
	}
	if m.confirmRotate || m.addingAgent || m.editing {
		return strings.Join(lines[len(lines)-m.height:], "\n")
	}
	rows := m.height - 1
	start := min(m.scroll, len(lines)-rows)
	hint := dimStyle.Render(fmt.Sprintf("  ↑/↓ scroll  ·  rows %d–%d of %d", start+1, start+rows, len(lines)))
	return strings.Join(append(slices.Clone(lines[start:start+rows]), hint), "\n")
}

func (m keyDetailModel) bodyLines() []string {
	return strings.Split(strings.TrimRight(m.body(), "\n"), "\n")
}

// maxScroll is the largest useful scroll: the one that shows the last row.
func (m keyDetailModel) maxScroll() int {
	return max(len(m.bodyLines())-(m.height-1), 0)
}

func (m keyDetailModel) body() string {
	k := m.key
	valueW := m.width - 1 - 18 - 2 // gutter + detailLabelStyle.Width + separator
	var sb strings.Builder

	title := sectionHeaderStyle.Width(m.width).Render(
		"Key: " + fitLeft(safeDisplay(k.IdentityPath()), m.width-10),
	)
	sb.WriteString(title + "\n\n")

	field := func(lbl, val string) {
		fmt.Fprintf(&sb, " %s  %s\n",
			detailLabelStyle.Render(lbl),
			detailValueStyle.Render(val),
		)
	}
	wrappedField := func(lbl, val string) {
		const labelWidth = 1 + 18 + 2 // gutter + detailLabelStyle.Width + separator
		const rightMargin = 30
		lines := wrapText(val, m.width-labelWidth-rightMargin)
		field(lbl, lines[0])
		for _, l := range lines[1:] {
			fmt.Fprintf(&sb, "%s%s\n", strings.Repeat(" ", labelWidth), detailValueStyle.Render(l))
		}
	}

	field("Algorithm", k.Algorithm)
	field("Bit size", fmt.Sprintf("%d", k.BitSize))
	field("Comment", fitRight(ifEmpty(safeDisplay(k.Comment), "-"), valueW))
	field("Fingerprint", ifEmpty(k.Fingerprint, "-"))
	// ModifiedAt is only read off a private file that parsed.
	modified := "-"
	if !k.ModifiedAt.IsZero() {
		modified = k.ModifiedAt.Format("2006-01-02 15:04:05")
	}
	field("Modified", modified)
	field("Has passphrase", boolLabel(k.HasPassphrase))
	field("Public only", boolLabel(k.IsPublicOnly))
	if !k.IsPublicOnly {
		agentStatus := dimStyle.Render("not loaded")
		if m.inAgent {
			agentStatus = okStyle.Render("✓ loaded")
		}
		field("In ssh-agent", agentStatus)
	}
	switch {
	case k.PrivateKeyPath != "":
		field("Private path", fitLeft(safeDisplay(k.PrivateKeyPath), valueW))
	case k.UnparsedPrivatePath != "":
		const note = "  (not recognized)"
		field("Private path", fitLeft(safeDisplay(k.UnparsedPrivatePath), valueW-len(note))+warnMsgStyle.Render(note))
	default:
		field("Private path", "-")
	}
	if k.PublicKeyPath != "" {
		field("Public path", fitLeft(safeDisplay(k.PublicKeyPath), valueW))
	}
	switch {
	case len(m.hosts) > 0:
		wrappedField("Hosts", safeDisplay(strings.Join(m.hosts, ", ")))
	case !k.IsPublicOnly && keys.IsDefaultIdentity(k.IdentityPath()):
		field("Hosts", dimStyle.Render("default key: ssh offers it to hosts without IdentityFile"))
	default:
		field("Hosts", dimStyle.Render("none"))
	}

	if m.confirmRotate {
		sb.WriteString(m.viewRotateForm())
		return sb.String()
	}

	if m.addingAgent {
		sb.WriteString("\n" + sectionHeaderStyle.Width(m.width).Render("Add to ssh-agent") + "\n\n")
		fmt.Fprintf(&sb, "%s%s  %s\n", rowGutter(true), detailLabelStyle.Render("Passphrase"), m.agentPass.View())
		if m.agentPassErr != "" {
			sb.WriteString("\n" + formErrorStyle.Render("  ✗  "+m.agentPassErr))
		}
		return sb.String()
	}

	if m.editing {
		sb.WriteString("\n" + sectionHeaderStyle.Width(m.width).Render("Edit Metadata") + "\n\n")
		sb.WriteString(m.viewEditTags())
		sb.WriteString("\n\n")
		sb.WriteString(m.viewEditNote())
		return sb.String()
	}

	if m.meta != nil {
		sb.WriteString("\n" + sectionHeaderStyle.Width(m.width).Render("Metadata") + "\n")
		if !m.meta.LastRotatedAt.IsZero() {
			field("Last rotated", m.meta.LastRotatedAt.Format("2006-01-02 15:04:05"))
		}
		if len(m.meta.Tags) > 0 {
			wrappedField("Tags", strings.Join(m.meta.Tags, ", "))
		} else {
			field("Tags", dimStyle.Render("none"))
		}
		if m.meta.Note != "" {
			wrappedField("Note", m.meta.Note)
		} else {
			field("Note", dimStyle.Render("none"))
		}
	}

	if len(m.findings) > 0 {
		sb.WriteString("\n" + sectionHeaderStyle.Width(m.width).Render("Findings") + "\n")
		for _, f := range m.findings {
			s := severityStyle[f.Severity]
			fmt.Fprintf(&sb, "  %s  %s\n", s.Render(fmt.Sprintf("%-8s", string(f.Severity))), fitRight(safeDisplay(f.Message), m.width-12))
			if f.Fix != "" {
				fmt.Fprintf(&sb, "            %s\n", dimStyle.Render(fitRight("fix: "+safeDisplay(f.Fix), m.width-12)))
			}
		}
	}

	return sb.String()
}

func (m keyDetailModel) viewRotateForm() string {
	var sb strings.Builder
	sb.WriteString("\n" + sectionHeaderStyle.Width(m.width).Render("Rotate Key") + "\n\n")

	inputWidth := m.width - 26
	if inputWidth < 20 {
		inputWidth = 20
	}

	labels := [3]string{"Comment", "Passphrase", "Confirm pass"}
	for i := range m.rotInputs {
		m.rotInputs[i].Width = inputWidth
		focused := m.rotateFocus == i
		fmt.Fprintf(&sb, "%s%s  %s\n",
			rowGutter(focused),
			detailLabelStyle.Render(labels[i]),
			m.rotInputs[i].View(),
		)
	}

	switch {
	case m.rotEmptyAsked:
		sb.WriteString("\n" + warnMsgStyle.Render(fitRight("  ⚠  "+m.rotFormErr, m.width)))
	case m.rotFormErr != "":
		sb.WriteString("\n" + formErrorStyle.Render(fitRight("  ✗  "+m.rotFormErr, m.width)))
	}
	return sb.String()
}

func (m keyDetailModel) viewEditTags() string {
	gutter := rowGutter(m.editFocus == 0)
	lbl := editSectionStyle.Render("Tags")

	var tags strings.Builder
	for i, tag := range predefinedTags {
		selected := slices.Contains(m.editTags, tag)
		cursor := i == m.tagCursor && m.editFocus == 0

		text := tag
		if selected {
			text = "[" + tag + "]"
		}
		var rendered string
		switch {
		case cursor && selected:
			rendered = tagActiveCursorStyle.Render(text)
		case cursor:
			rendered = tagCursorStyle.Render(text)
		case selected:
			rendered = tagSelectedStyle.Render(text) + "  "
		default:
			rendered = dimStyle.Render(text) + "  "
		}
		tags.WriteString(rendered)
		if cursor {
			tags.WriteString("  ")
		}
	}

	return gutter + lbl + "  " + tags.String()
}

func (m keyDetailModel) viewEditNote() string {
	// Focus is shown by the textarea's left strip turning mint, so the label
	// keeps a plain 2-col indent (no accent bar) and aligns with Tags.
	lbl := editSectionStyle.Render("Note ")
	return "  " + lbl + "\n" + m.noteInput.View()
}

// wrapText wraps s to lines of at most width runes.
// It breaks at spaces when possible; long words are split mid-rune.
func wrapText(s string, width int) []string {
	if width <= 0 {
		return []string{s}
	}
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			lines = append(lines, "")
			continue
		}
		line := []rune{}
		for _, word := range words {
			wr := []rune(word)
			// word itself exceeds width, so split it
			for len(wr) > 0 {
				space := width - len(line)
				if len(line) > 0 {
					space-- // account for the space before word
				}
				if space <= 0 {
					lines = append(lines, string(line))
					line = []rune{}
					space = width
				}
				if len(line) == 0 {
					if len(wr) <= width {
						line = append(line, wr...)
						wr = nil
					} else {
						lines = append(lines, string(wr[:width]))
						wr = wr[width:]
					}
				} else {
					if len(wr) <= space {
						line = append(line, ' ')
						line = append(line, wr...)
						wr = nil
					} else {
						lines = append(lines, string(line))
						line = []rune{}
					}
				}
			}
		}
		if len(line) > 0 {
			lines = append(lines, string(line))
		}
	}
	return lines
}

func ifEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func boolLabel(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// keyHosts names the config blocks whose IdentityFile points at k, private or
// public file. The Global block applies to every host.
func keyHosts(cfg *config.Config, k keys.Key) []string {
	if cfg == nil {
		return nil
	}
	paths := map[string]bool{}
	for _, p := range []string{k.PrivateFilePath(), k.PublicKeyPath} {
		if p != "" {
			paths[filepath.Clean(p)] = true
		}
	}
	var hosts []string
	add := func(b *config.Block, name string) {
		values, _ := config.GetParam(b, "IdentityFile")
		for _, v := range values {
			if p, ok := config.ExpandPath(v); ok && paths[filepath.Clean(p)] {
				hosts = append(hosts, name)
				return
			}
		}
	}
	add(&cfg.Global, "all hosts")
	for i := range cfg.Blocks {
		b := &cfg.Blocks[i]
		name := b.Pattern
		if b.IsMatch {
			name = "Match " + name
		}
		add(b, name)
	}
	return hosts
}
