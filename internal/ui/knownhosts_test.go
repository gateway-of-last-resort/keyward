package ui

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// writeKnownHostsFile writes a known_hosts file with n plain ed25519 entries
// (hosts host1.example … hostN.example) into a fresh temp SSH dir and returns
// that dir.
func writeKnownHostsFile(t *testing.T, n int) string {
	t.Helper()
	sshDir := t.TempDir()
	var b strings.Builder
	for i := 1; i <= n; i++ {
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		sshPub, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatalf("ssh.NewPublicKey: %v", err)
		}
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
		fmt.Fprintf(&b, "host%d.example %s\n", i, line)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "known_hosts"), []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	return sshDir
}

// khModel is a root model on the Known Hosts tab of an SSH dir holding n
// entries, read the way the program reads them.
func khModel(t *testing.T, n int) (Model, string) {
	t.Helper()
	sshDir := writeKnownHostsFile(t, n)
	m := Model{active: ScreenKeys, sshDir: sshDir, vaultDir: t.TempDir(), width: 100, height: 30}
	m = press(t, m.propagateSize(), "tab", "tab", "tab")
	if m.active != ScreenKnownHosts {
		t.Fatalf("active = %v, want ScreenKnownHosts", m.active)
	}
	return m, filepath.Join(sshDir, "known_hosts")
}

func TestKnownHosts_NavigatePopulatesFromFile(t *testing.T) {
	m, _ := khModel(t, 3)
	if len(m.knownHosts.entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(m.knownHosts.entries))
	}
}

// d asks before anything is forgotten; n or esc withdraws the question and y
// forgets the entry under the cursor.
func TestKnownHosts_ForgetAsksFirst(t *testing.T) {
	m, path := khModel(t, 3)
	before, _ := os.ReadFile(path)
	m = press(t, m, "d")
	if m.confirm == nil || m.confirm.question != "forget host1.example?" {
		t.Fatalf("question = %+v", m.confirm)
	}
	if hints := strings.Join(m.hintsBar(), " "); !strings.Contains(hints, "y forget") || !strings.Contains(hints, "n / esc cancel") {
		t.Errorf("the hints show the answer keys: %q", hints)
	}
	m = press(t, m, "esc")
	if after, _ := os.ReadFile(path); m.confirm != nil || string(after) != string(before) {
		t.Fatal("esc must withdraw the question and leave the file alone")
	}
	if m.active != ScreenKnownHosts {
		t.Fatal("esc on the tab itself goes nowhere")
	}
}

func TestKnownHosts_ForgetRemovesEntryAndKeepsSize(t *testing.T) {
	m, _ := khModel(t, 3)
	m = press(t, m, "down") // host2.example
	wantH := m.knownHosts.height
	m = press(t, m, "d", "y")

	if len(m.knownHosts.entries) != 2 {
		t.Fatalf("entries after forget = %d, want 2", len(m.knownHosts.entries))
	}
	for _, e := range m.knownHosts.entries {
		if e.Hosts[0] == "host2.example" {
			t.Fatal("host2.example should have been forgotten")
		}
	}
	// The "forgot" message takes its rows (plus the blank one above it) from the list.
	if want := wantH - m.messageHeight(); m.knownHosts.height != want || m.knownHosts.width == 0 {
		t.Fatalf("size not retained after forget: w=%d h=%d (want h=%d)",
			m.knownHosts.width, m.knownHosts.height, want)
	}
}

// If known_hosts was rewritten after the screen loaded it, forgetting must not
// remove whatever now sits on the remembered line: it reports the change and
// reloads the list instead.
func TestKnownHosts_ForgetAfterExternalChangeReloads(t *testing.T) {
	m, path := khModel(t, 3)
	m = press(t, m, "down", "down") // host3.example on line 3

	// Another tool drops the first line; host3 moves up to line 2.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := strings.SplitN(string(data), "\n", 2)[1]
	if err := os.WriteFile(path, []byte(rewritten), 0o600); err != nil {
		t.Fatal(err)
	}
	m = press(t, m, "d", "y")

	if m.status.level != statusError || !strings.Contains(m.status.text, "not forgotten") {
		t.Fatalf("expected an error telling the user the file changed; got %+v", m.status)
	}
	if got, _ := os.ReadFile(path); string(got) != rewritten {
		t.Fatalf("known_hosts modified despite the change:\n%s", got)
	}
	if len(m.knownHosts.entries) != 2 {
		t.Fatalf("entries after reload = %d, want 2", len(m.knownHosts.entries))
	}
}

func TestKnownHosts_EmptyScreenNoCrash(t *testing.T) {
	m := knownHostsModel{width: 80, height: 20}
	// d on an empty list is a no-op and must not panic.
	m, cmd := m.update(k("d"))
	if cmd != nil {
		t.Fatal("d on empty list should do nothing")
	}
	if !strings.Contains(m.view(), "no known_hosts entries") {
		t.Fatalf("empty view missing placeholder:\n%s", m.view())
	}
}
