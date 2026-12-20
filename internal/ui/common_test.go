package ui

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// The delete question names every file that goes, an unrecognised private
// file included, and where they are.
func TestDeleteKeyQuestion(t *testing.T) {
	dir := kit.DisplayPath(filepath.Dir(filepath.FromSlash("/ssh/k")))
	cases := []struct {
		key  keys.Key
		want string
	}{
		{keys.Key{PrivateKeyPath: "/ssh/work", PublicKeyPath: "/ssh/work.pub"}, "delete work and work.pub from " + dir + "?"},
		{keys.Key{UnparsedPrivatePath: "/ssh/id_x", PublicKeyPath: "/ssh/id_x.pub"}, "delete id_x (not a recognized key) and id_x.pub from " + dir + "?"},
		{keys.Key{PublicKeyPath: "/ssh/only.pub", IsPublicOnly: true}, "delete only.pub from " + dir + "?"},
	}
	for _, c := range cases {
		if got := deleteKeyQuestion(c.key); !strings.HasPrefix(got, c.want) {
			t.Errorf("question = %q, want it to start with %q", got, c.want)
		}
	}
}

func TestCanAddToAgent(t *testing.T) {
	k := keys.Key{PrivateKeyPath: "/ssh/k", Fingerprint: "SHA256:k"}
	with := &appData{agent: app.Agent{Available: true, Loaded: map[string]bool{}}}
	if !canAddToAgent(with, k) {
		t.Error("a readable key and an agent: A works")
	}
	if canAddToAgent(&appData{}, k) {
		t.Error("no agent: no A")
	}
	if canAddToAgent(with, keys.Key{PublicKeyPath: "/ssh/k.pub", Fingerprint: "SHA256:k"}) {
		t.Error("a public-only key has nothing to load")
	}
	with.agent.Loaded["SHA256:k"] = true
	if canAddToAgent(with, k) {
		t.Error("a loaded key is not offered again")
	}
}

// A key with a passphrase opens the passphrase form; the form refuses an
// empty passphrase, empties its field once it hands the passphrase on, stays
// open while the agent works, and the root closes it when the key is in.
func TestAgentForm(t *testing.T) {
	key := keys.Key{PrivateKeyPath: "/ssh/k", Fingerprint: "SHA256:k", HasPassphrase: true}
	m := Model{active: ScreenKeys, width: 100, height: 30}
	m = applyUI(m, addKeyToAgent(key))
	f := topIs[agentForm](t, m)
	if !f.capturing() {
		t.Fatal("the form takes the keys")
	}
	m, _ = sendRoot(t, m, "enter")
	m, _ = sendRoot(t, m, "enter")
	if f = topIs[agentForm](t, m); f.form.Error("passphrase") == "" {
		t.Fatal("an empty passphrase is refused under the field")
	}
	m, _ = sendRoot(t, m, "up")
	m, _ = sendRoot(t, m, "secret")
	m, _ = sendRoot(t, m, "enter")
	next, cmd := m.Update(k("enter"))
	m = next.(Model)
	if f = topIs[agentForm](t, m); f.form.Value("passphrase") != "" || cmd == nil {
		t.Fatalf("submit hands the passphrase on and empties the field; value=%q", f.form.Value("passphrase"))
	}
	next, _ = m.Update(agentAddedMsg{})
	if _, open := next.(Model).top().(agentForm); open {
		t.Error("the form closes once the key is in the agent")
	}
	m = applyUI(Model{active: ScreenKeys, width: 100, height: 30}, addKeyToAgent(key))
	m, _ = sendRoot(t, m, "esc")
	if _, open := m.top().(agentForm); open {
		t.Error("esc closes the form")
	}
}

// A wrong passphrase comes back as an errMsg naming the passphrase field: it
// goes under the field of the open form, not to the message area.
func TestAgentForm_WrongPassphraseUnderTheField(t *testing.T) {
	key := keys.Key{PrivateKeyPath: "/ssh/k", Fingerprint: "SHA256:k", HasPassphrase: true}
	m := applyUI(Model{active: ScreenKeys, width: 100, height: 30}, addKeyToAgent(key))
	err := &app.FieldError{Field: app.FieldPassphrase, Err: errors.New("wrong passphrase")}
	next, _ := m.Update(errMsg{err})
	m = next.(Model)
	if f := topIs[agentForm](t, m); f.form.Error("passphrase") != "wrong passphrase" {
		t.Errorf("error under the field = %q", f.form.Error("passphrase"))
	}
	if m.status.text != "" {
		t.Errorf("the message area should stay empty: %q", m.status.text)
	}
	// Without a form that takes it, the same error goes to the message area.
	next, _ = Model{active: ScreenKeys, width: 100, height: 30}.Update(errMsg{err})
	if next.(Model).status.text != "wrong passphrase" {
		t.Error("an error no form takes is shown in the message area")
	}
}

// A layer with no summary of its own keeps the tab's in the header.
func TestHeader_LayerKeepsTabSummary(t *testing.T) {
	m := Model{active: ScreenKeys, width: 100, height: 30, keys: keyFixture()}
	m = m.refreshAll()
	m = applyUI(m, addKeyToAgent(keys.Key{PrivateKeyPath: "/ssh/k", HasPassphrase: true}))
	if line := m.header()[0]; !strings.Contains(line, m.keyList.summary()) {
		t.Errorf("header over a layer = %q, want the tab's %q", line, m.keyList.summary())
	}
}

func TestAgentField(t *testing.T) {
	for _, tc := range []struct {
		name  string
		agent app.Agent
		field string
		msg   string
	}{
		{"no socket", app.Agent{Note: "SSH_AUTH_SOCK is not set"}, "not available (SSH_AUTH_SOCK is not set)", "ssh-agent not available: SSH_AUTH_SOCK is not set"},
		{"no reason", app.Agent{}, "not available", "ssh-agent not available"},
		{"loaded", app.Agent{Available: true, Loaded: map[string]bool{"SHA256:x": true}}, "✓ loaded", ""},
		{"not loaded", app.Agent{Available: true, Loaded: map[string]bool{}}, "not loaded", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := stripANSI(agentField(tc.agent, "")); got != "-" {
				t.Errorf("a key with no fingerprint shows %q, want -", got)
			}
			if got := stripANSI(agentField(tc.agent, "SHA256:x")); got != tc.field {
				t.Errorf("agentField = %q, want %q", got, tc.field)
			}
			if tc.msg != "" && agentMissing(tc.agent) != tc.msg {
				t.Errorf("agentMissing = %q, want %q", agentMissing(tc.agent), tc.msg)
			}
		})
	}
}

// A form error too long for its lines keeps its cause: the middle goes.
func TestErrorLines_KeepTheCause(t *testing.T) {
	err := fmt.Errorf("stat /%s: no such file or directory", strings.Repeat("long/path/", 30))
	lines := errorLines(err, 70, 3)
	if len(lines) > 3 || !strings.HasSuffix(lines[len(lines)-1], "no such file or directory") {
		t.Fatalf("lines = %q", lines)
	}
	for _, l := range lines {
		if kit.Width(l) > 70 {
			t.Errorf("line %q is %d cells", l, kit.Width(l))
		}
	}
}

func TestHostsField(t *testing.T) {
	k := keys.Key{PrivateKeyPath: "/h/.ssh/id_x", PublicKeyPath: "/h/.ssh/id_x.pub"}
	cfg := config.ParseBytes("/h/.ssh/config", []byte("Host a\n    IdentityFile /h/.ssh/id_x\n"))
	def := keys.Key{PrivateKeyPath: "/h/.ssh/id_ed25519", PublicKeyPath: "/h/.ssh/id_ed25519.pub"}
	for _, tc := range []struct {
		name  string
		d     appData
		k     keys.Key
		want  string
		known bool
	}{
		{"used", appData{cfg: &cfg}, k, "a", true},
		{"no config", appData{}, k, "none", false},
		{"unreadable config", appData{cfgErr: errors.New("permission denied")}, k, "-", false},
		{"default key", appData{cfg: &cfg}, def, "default key: ssh offers it to hosts without IdentityFile", false},
	} {
		if got, known := hostsField(&tc.d, tc.k); got != tc.want || known != tc.known {
			t.Errorf("%s: hostsField = %q, %v; want %q, %v", tc.name, got, known, tc.want, tc.known)
		}
	}
}

func TestAlgoName(t *testing.T) {
	for in, want := range map[string]string{
		"ssh-ed25519":                         "ed25519",
		"ssh-rsa":                             "rsa",
		"ssh-dss":                             "dsa",
		"ecdsa-sha2-nistp521":                 "ecdsa",
		"sk-ssh-ed25519@openssh.com":          "ed25519-sk",
		"sk-ecdsa-sha2-nistp256@openssh.com":  "ecdsa-sk",
		"ssh-ed25519-cert-v01@openssh.com":    "ed25519-cert",
		"sk-ssh-ed25519-cert-v01@openssh.com": "ed25519-sk-cert",
		"":                                    "",
	} {
		if got := algoName(in); got != want {
			t.Errorf("algoName(%q) = %q, want %q", in, got, want)
		}
	}
}
