package ui

import (
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
)

// The delete question names every file that goes, an unrecognised private
// file included, and where they are.
func TestDeleteKeyQuestion(t *testing.T) {
	cases := []struct {
		key  keys.Key
		want string
	}{
		{keys.Key{PrivateKeyPath: "/ssh/work", PublicKeyPath: "/ssh/work.pub"}, "delete work and work.pub from /ssh?"},
		{keys.Key{UnparsedPrivatePath: "/ssh/id_x", PublicKeyPath: "/ssh/id_x.pub"}, "delete id_x (not a recognized key) and id_x.pub from /ssh?"},
		{keys.Key{PublicKeyPath: "/ssh/only.pub", IsPublicOnly: true}, "delete only.pub from /ssh?"},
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
