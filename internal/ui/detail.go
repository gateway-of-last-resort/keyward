package ui

import (
	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// keyDetailModel is the layer that shows one SSH key in full. Its forms
// (rotation, tags and note, the agent passphrase) are layers on top of it.
type keyDetailModel struct {
	width, height int
	scroll        int // first body row shown when the body is taller than the screen

	key      keys.Key
	findings []audit.AuditResult
	meta     *storage.KeyMetadata
	hosts    string // the Hosts row, as hostsField words it
	canAdd   bool   // the key can be loaded into the ssh-agent
	agent    app.Agent
	clip     app.ClipboardKind
}

// The agent state comes with refresh, so the last argument is not read.
func newKeyDetailModel(k keys.Key, results []audit.AuditResult, store *storage.Store, _ bool) keyDetailModel {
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
			meta = &m
		}
	}
	return keyDetailModel{width: minWidth - 2, key: k, findings: findings, meta: meta}
}

// Each *Blocked method says why an action is not offered, or "" when it is.

func (m keyDetailModel) copyBlocked() string {
	switch {
	case m.key.PublicKeyPath == "":
		return "there is no public key to copy"
	case m.clip == app.ClipboardNone:
		return app.ErrNoClipboard.Error()
	}
	return ""
}

func (m keyDetailModel) agentBlocked() string {
	switch {
	case m.canAdd:
		return ""
	case !m.agent.Available:
		return agentMissing(m.agent)
	case m.key.PrivateKeyPath == "" || m.key.Fingerprint == "":
		return "no usable private key to add to the ssh-agent"
	}
	return "already in the ssh-agent"
}

func (m keyDetailModel) rotateBlocked() string {
	switch {
	case m.key.PrivateKeyPath == "":
		return "there is no usable private key to rotate"
	case !app.CanRotate(m.key):
		return "only ed25519 and rsa keys can be rotated"
	}
	return ""
}

func (m keyDetailModel) editBlocked() string {
	// Metadata is stored under the fingerprint.
	if m.key.Fingerprint == "" {
		return "a key without a fingerprint cannot have tags or a note"
	}
	return ""
}

func (m keyDetailModel) update(msg tea.Msg) (keyDetailModel, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	refuse := func(why string) (keyDetailModel, tea.Cmd) { return m, showStatus(statusNotice, why) }
	switch {
	case kit.KeyBack.Is(km):
		return m, popLayer()

	case kit.KeyCopy.Is(km):
		if why := m.copyBlocked(); why != "" {
			return refuse(why)
		}
		k := m.key
		return m, func() tea.Msg {
			line, err := app.PublicKeyLine(k)
			return copyMsg{text: line, what: "public key", err: err}
		}

	case kit.KeyEdit.Is(km):
		if why := m.editBlocked(); why != "" {
			return refuse(why)
		}
		return m, pushLayer(newMetaForm(m.key, m.meta))

	case kit.KeyAgent.Is(km):
		if why := m.agentBlocked(); why != "" {
			return refuse(why)
		}
		return m, addKeyToAgent(m.key)

	case kit.KeyAct.Is(km):
		if why := m.rotateBlocked(); why != "" {
			return refuse(why)
		}
		return m, pushLayer(newRotateForm(m.key, m.meta))

	case kit.KeyDelete.Is(km):
		return m, askDeleteKey(m.key)
	}
	return m.scrolled(km), nil
}

// scrolled moves the body for the movement keys.
func (m keyDetailModel) scrolled(msg tea.KeyMsg) keyDetailModel {
	page := max(m.height-2, 1)
	switch {
	case kit.KeyUp.Is(msg):
		m.scroll--
	case kit.KeyDown.Is(msg):
		m.scroll++
	case kit.KeyPageUp.Is(msg):
		m.scroll -= page
	case kit.KeyPageDown.Is(msg):
		m.scroll += page
	case kit.KeyTop.Is(msg):
		m.scroll = 0
	case kit.KeyBottom.Is(msg):
		m.scroll = m.maxScroll()
	}
	return m.clampScroll()
}

func (m keyDetailModel) clampScroll() keyDetailModel {
	m.scroll = max(min(m.scroll, m.maxScroll()), 0)
	return m
}

// ── disk commands ─────────────────────────────────────────────────────────────

func rotateKeyCmd(k keys.Key, oldTags []string, oldNote, comment, passphrase string) tea.Cmd {
	return func() tea.Msg {
		r, err := app.RotateKey(k, comment, passphrase)
		if err != nil {
			return errMsg{err}
		}
		return keyRotatedMsg{
			oldPath:        k.PrivateKeyPath,
			bakPath:        r.Backup,
			oldFingerprint: k.Fingerprint,
			oldTags:        oldTags,
			oldNote:        oldNote,
			newKey:         r.New,
		}
	}
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m keyDetailModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	return m.clampScroll()
}

func (m keyDetailModel) handle(msg tea.Msg) (screen, tea.Cmd) { return m.update(msg) }

// bindings puts scrolling last: the hint bar drops it first, and the footer
// already says there is more.
func (m keyDetailModel) bindings() []key.Binding {
	if m.maxScroll() == 0 {
		return m.actions()
	}
	return append(m.actions(), kit.KeyMove.Bind("scroll"))
}

func (m keyDetailModel) actions() []key.Binding {
	var out []key.Binding
	offer := func(blocked string, b key.Binding) {
		if blocked == "" {
			out = append(out, b)
		}
	}
	offer(m.copyBlocked(), kit.KeyCopy.Bind("copy pubkey"))
	offer(m.editBlocked(), kit.KeyEdit.Bind("edit"))
	offer(m.agentBlocked(), kit.KeyAgent.Bind("agent"))
	offer(m.rotateBlocked(), kit.KeyAct.Bind("rotate"))
	return append(out, kit.KeyDelete.Bind("delete"), kit.KeyBack.Bind("back"))
}

func (m keyDetailModel) helpBindings() []key.Binding {
	return append(m.actions(),
		kit.KeyMove.Bind("scroll"), kit.KeyPage.Bind("page"), kit.KeyEnds.Bind("top / bottom"))
}

func (m keyDetailModel) capturing() bool { return false }

func (m keyDetailModel) inputLine(int) string { return "" }

func (m keyDetailModel) summary() string { return "" }

// refresh shows the key as d has it now: its findings, metadata, hosts and
// agent state. A key no longer in d keeps what it showed.
func (m keyDetailModel) refresh(d *appData) screen {
	m.agent, m.clip = d.agent, d.clip
	path := m.key.IdentityPath()
	for _, k := range d.keys {
		if k.IdentityPath() != path {
			continue
		}
		fresh := newKeyDetailModel(k, d.report.Results, d.store, false)
		m.key, m.findings, m.meta = k, fresh.findings, fresh.meta
		m.hosts = hostsField(d, k)
		break
	}
	m.canAdd = canAddToAgent(d, m.key)
	return m.clampScroll()
}
