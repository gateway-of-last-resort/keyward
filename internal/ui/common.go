package ui

// Helpers used by more than one screen. They live outside the screen files so
// one screen's rewrite cannot break another.

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// errorLines wraps a form error to width in at most n lines. Too long, it
// loses its middle (usually a long path) so the cause at the end still shows.
func errorLines(err error, width, n int) []string {
	text := "✗  " + kit.StripControl(err.Error())
	lines := kit.Wrap(text, width)
	for total, cut := kit.Width(text), 8; len(lines) > n && cut < total; cut += 8 {
		lines = kit.Wrap(kit.FitMiddle(text, total-cut), width)
	}
	if len(lines) > n {
		lines = lines[:n]
		lines[n-1] = kit.FitRight(lines[n-1]+"…", width)
	}
	return lines
}

// hostsField is a key's Hosts row, alike in the key list's panel and in the
// details: the hosts that use it (known is true), or else a faint note: "-"
// while the config cannot be read, the default-key note for a key ssh offers
// on its own, "none" otherwise.
func hostsField(d *appData, k keys.Key) (text string, known bool) {
	hosts := kit.StripControl(strings.Join(keyHosts(d.cfg, k), ", "))
	switch {
	case d.cfgErr != nil:
		return kit.Dash(""), false
	case hosts != "":
		return hosts, true
	case !k.IsPublicOnly && keys.IsDefaultIdentity(k.IdentityPath()):
		return "default key: ssh offers it to hosts without IdentityFile", false
	}
	return kit.None(""), false
}

// agentRows is the ssh-agent row as label/value lines labelW and valueW wide,
// alike in the key list's panel and in the details. The value comes styled, so
// lipgloss wraps it rather than kit.Wrap.
func agentRows(a app.Agent, fingerprint string, labelW, valueW int) []string {
	value := detailValueStyle.Width(valueW).Render(agentField(a, fingerprint))
	var out []string
	label := "ssh-agent"
	for _, l := range strings.Split(value, "\n") {
		out = append(out, kit.KV(label, l, labelW))
		label = ""
	}
	return out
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

// askDeleteKey asks before k's files are removed. The key list and the key
// details both offer d; they ask the same question and run the same command.
func askDeleteKey(k keys.Key) tea.Cmd {
	return askConfirm(deleteKeyQuestion(k), "delete",
		runBusy("deleting "+kit.StripControl(filepath.Base(k.IdentityPath())), deleteKeyCmd(k)))
}

// deleteKeyQuestion names every file a delete removes, an unrecognised
// private file included: nothing else would tell the user it goes too.
func deleteKeyQuestion(k keys.Key) string {
	var names []string
	if p := k.PrivateFilePath(); p != "" {
		name := kit.StripControl(filepath.Base(p))
		if k.PrivateKeyPath == "" {
			name += " (not a recognized key)"
		}
		names = append(names, name)
	}
	if k.PublicKeyPath != "" {
		names = append(names, kit.StripControl(filepath.Base(k.PublicKeyPath)))
	}
	return fmt.Sprintf("delete %s from %s? This cannot be undone",
		strings.Join(names, " and "), kit.DisplayPath(filepath.Dir(k.IdentityPath())))
}

// deleteKeyCmd removes k's files; the root drops the key and closes its
// details when keyDeletedMsg arrives.
func deleteKeyCmd(k keys.Key) tea.Cmd {
	return func() tea.Msg {
		if err := app.DeleteKey(k); err != nil {
			return errMsg{err}
		}
		return keyDeletedMsg{path: k.IdentityPath()}
	}
}

// algoName is a key type as ssh-keygen -t names it, the same in the key list,
// its panel and the details: "ssh-ed25519" is "ed25519", a hardware key adds
// "-sk", a certificate "-cert"; the bit size tells the ECDSA curves apart.
func algoName(t string) string {
	t, _, _ = strings.Cut(t, "@")
	t, cert := strings.CutSuffix(t, "-cert-v01")
	t, sk := strings.CutPrefix(t, "sk-")
	t = strings.TrimPrefix(t, "ssh-")
	switch {
	case strings.HasPrefix(t, "ecdsa"):
		t = "ecdsa"
	case t == "dss":
		t = "dsa"
	}
	if sk {
		t += "-sk"
	}
	if cert {
		t += "-cert"
	}
	return t
}

// agentField is a key's ssh-agent row, alike in the key list's panel and in
// the details. A file that is not a recognized key has no fingerprint to look
// up, so its row is unknown.
func agentField(a app.Agent, fingerprint string) string {
	switch {
	case fingerprint == "":
		return kit.Dash("")
	case !a.Available && a.Note == "":
		return kit.Faint("not available")
	case !a.Available:
		return kit.Faint("not available (" + a.Note + ")")
	case a.Loaded[fingerprint]:
		return kit.Toned(kit.ToneOK, "✓ loaded")
	}
	return "not loaded"
}

// agentMissing is what A says when there is no ssh-agent to add a key to.
func agentMissing(a app.Agent) string {
	if a.Note == "" {
		return "ssh-agent not available"
	}
	return "ssh-agent not available: " + a.Note
}

// canAddToAgent reports whether A can load k: an agent to load into, a
// private key it can read, and not loaded already.
// whyNoCopy says why c cannot copy k's public key, or "" when it can: the
// same reason, in the same order, in the key list and the details.
func whyNoCopy(k keys.Key, clip app.ClipboardKind) string {
	switch {
	case k.PublicKeyPath == "":
		return "there is no public key to copy"
	case clip == app.ClipboardNone:
		return app.ErrNoClipboard.Error()
	}
	return ""
}

// whyNoAgent says why A cannot add k to the ssh-agent, or "" when it can.
func whyNoAgent(a app.Agent, k keys.Key, canAdd bool) string {
	switch {
	case canAdd:
		return ""
	case !a.Available:
		return agentMissing(a)
	case k.PrivateKeyPath == "" || k.Fingerprint == "":
		return "no usable private key to add to the ssh-agent"
	}
	return "already in the ssh-agent"
}

func canAddToAgent(d *appData, k keys.Key) bool {
	return d.agent.Available && k.PrivateKeyPath != "" && k.Fingerprint != "" && !d.agent.Loaded[k.Fingerprint]
}

// addKeyToAgent is what A does, in the key list and in the details alike: a
// key without a passphrase goes straight to the agent, one with a passphrase
// first opens agentForm.
func addKeyToAgent(k keys.Key) tea.Cmd {
	if k.HasPassphrase {
		return pushLayer(newAgentForm(k))
	}
	return runBusy("adding "+kit.StripControl(filepath.Base(k.PrivateKeyPath))+" to ssh-agent", addToAgentCmd(k, nil))
}

// agentForm asks for a key's passphrase and loads the key into the ssh-agent.
// It stays open on a wrong passphrase, and the root closes it once the key
// is in.
type agentForm struct {
	key  keys.Key
	form kit.Form
}

func newAgentForm(k keys.Key) agentForm {
	return agentForm{key: k, form: kit.NewForm(
		"Add to ssh-agent  "+kit.StripControl(filepath.Base(k.PrivateKeyPath)),
		kit.PasswordField("passphrase", "Passphrase", "the key's passphrase"),
		kit.Button("add", "Add to agent"),
	)}
}

func (f agentForm) setSize(w, h int) screen {
	f.form = f.form.SetSize(w, h)
	return f
}

func (f agentForm) handle(msg tea.Msg) (screen, tea.Cmd) {
	var ev kit.FormEvent
	var cmd tea.Cmd
	f.form, ev, cmd = f.form.Update(msg)
	switch ev {
	case kit.FormCancel:
		f.form = f.form.ClearSecrets()
		return f, popLayer()
	case kit.FormSubmit:
		pass := f.form.Value("passphrase")
		if pass == "" {
			f.form = f.form.SetError("passphrase", "enter the key's passphrase")
			return f, nil
		}
		// The command owns its copy and zeroes it; the field is emptied now so
		// the passphrase does not stay in the model.
		f.form = f.form.ClearSecrets()
		return f, runBusy("adding "+kit.StripControl(filepath.Base(f.key.PrivateKeyPath))+" to ssh-agent",
			addToAgentCmd(f.key, []byte(pass)))
	}
	return f, cmd
}

// fieldError puts a wrong passphrase under the field, so it can be retyped.
func (f agentForm) fieldError(field app.Field, err error) (screen, bool) {
	if field != app.FieldPassphrase {
		return f, false
	}
	f.form = f.form.SetError(string(field), err.Error())
	return f, true
}

func (f agentForm) view() string            { return f.form.View() }
func (f agentForm) bindings() []key.Binding { return f.form.Keys() }
func (f agentForm) capturing() bool         { return true }
func (f agentForm) inputLine(int) string    { return "" }
func (f agentForm) summary() string         { return "" }
func (f agentForm) refresh(*appData) screen { return f }
