package ui

import (
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/keys"
)

// A key generated into another directory must not join the list (it vanished at
// the next rescan); a notice, not an error, tells the user where it went, and the
// next key press dismisses it.
func TestGenerate_KeyOutsideSSHDirNotListed(t *testing.T) {
	m := Model{active: ScreenKeys, sshDir: "/home/u/.ssh", width: 100, height: 30}
	outside := keys.Key{PrivateKeyPath: "/tmp/keys/id_x", PublicKeyPath: "/tmp/keys/id_x.pub", Fingerprint: "SHA256:x"}

	next, _ := m.Update(keyGeneratedMsg{key: outside})
	m = next.(Model)
	if len(m.keys) != 0 {
		t.Fatalf("key outside the SSH dir was listed: %+v", m.keys)
	}
	if m.status.level != statusNotice || !strings.Contains(m.status.text, "/tmp/keys/id_x") {
		t.Fatalf("expected a notice naming the key's path; got %+v", m.status)
	}
	if area := strings.Join(m.messageLines(), "\n"); !strings.Contains(area, "⚠  key saved to /tmp/keys/id_x") {
		t.Fatalf("message area does not show the notice: %q", area)
	}
	if strings.Contains(strings.Join(m.hintsBar(), "\n"), "key saved") {
		t.Error("the notice must not take the place of the navigation hints")
	}
	next, _ = m.Update(clearStatusMsg{token: m.statusToken})
	if next.(Model).status.text != "" {
		t.Error("the notice should go when its timer fires")
	}
	// A long path wraps inside the frame instead of pushing past it.
	long := keys.Key{PrivateKeyPath: "/" + strings.Repeat("deep/", 40) + "id_z", Fingerprint: "SHA256:z"}
	next, _ = m.Update(keyGeneratedMsg{key: long})
	for _, l := range next.(Model).messageLines() {
		if lipgloss.Width(l) > m.innerWidth() {
			t.Fatalf("message line wider than the frame (%d > %d): %q", lipgloss.Width(l), m.innerWidth(), l)
		}
	}

	inside := keys.Key{PrivateKeyPath: "/home/u/.ssh/id_y", PublicKeyPath: "/home/u/.ssh/id_y.pub", Fingerprint: "SHA256:y"}
	next, _ = m.Update(keyGeneratedMsg{key: inside})
	if got := next.(Model).keys; len(got) != 1 || got[0].PrivateKeyPath != inside.PrivateKeyPath {
		t.Fatalf("key inside the SSH dir should be listed; got %+v", got)
	}
}

// keysFormResult runs the operation a form started through runBusy and returns
// what it produced.
func keysFormResult(t *testing.T, cmd tea.Cmd) tea.Msg {
	t.Helper()
	if cmd == nil {
		t.Fatal("the form started nothing")
	}
	steps, ok := sequence(cmd())
	if !ok || len(steps) != 2 {
		t.Fatal("the form did not start a busy operation")
	}
	done, ok := steps[1]().(busyDoneMsg)
	if !ok {
		t.Fatal("the operation did not end with busyDoneMsg")
	}
	return done.result
}

// genRun submits the form, runs the generation and hands the result back.
func genRun(t *testing.T, m generateModel) (generateModel, tea.Cmd) {
	t.Helper()
	m, cmd := m.submit()
	next, cmd := m.handle(keysFormResult(t, cmd))
	return next.(generateModel), cmd
}

// The whole flow through the root: the form closes and the list has the key.
func TestGenerate_ThroughTheRoot(t *testing.T) {
	m := fullModel(t)
	m.keys = nil
	m = m.refreshAll()

	m, _ = sendRoot(t, m, "a")
	// Algorithm, then name, directory, comment, both passphrases, the toggle.
	for _, key := range strings.Fields("down down down down down down space down") {
		m, _ = sendRoot(t, m, key)
	}
	m = press(t, m, "enter")

	topIs[keyListModel](t, m)
	if len(m.keyList.items) != 1 || keysSelected(m.keyList) != "id_ed25519" {
		t.Fatalf("list after generating: %d keys, status %q", len(m.keyList.items), m.status.text)
	}
}

func TestGenerate_FileNameRequired(t *testing.T) {
	m := genSet(t, newGenerateModel(t.TempDir()), genName, "")
	got, cmd := m.submit()
	if cmd != nil || got.form.Error(genName) != "enter a file name" {
		t.Fatalf("error = %q", got.form.Error(genName))
	}
}

func TestGenerate_PassphraseMismatch(t *testing.T) {
	m := genSet(t, newGenerateModel(t.TempDir()), genPass, "aaa")
	m = genSet(t, m, genConfirm, "bbb")
	got, cmd := m.submit()
	if cmd != nil || !strings.Contains(got.form.Error(genConfirm), "do not match") {
		t.Fatalf("error = %q", got.form.Error(genConfirm))
	}
}

func TestGenerate_EmptyPassphraseRequiresToggle(t *testing.T) {
	got, cmd := newGenerateModel(t.TempDir()).submit()
	if cmd != nil || !strings.Contains(got.form.Error(genPass), "allow an empty one") {
		t.Fatalf("error = %q", got.form.Error(genPass))
	}
}

func TestGenerate_Ed25519Creates(t *testing.T) {
	dir := t.TempDir()
	m := genChoose(t, newGenerateModel(dir), genEmpty, "space")
	_, cmd := genRun(t, m)

	steps, ok := sequence(runCmd(cmd))
	if !ok || len(steps) != 2 {
		t.Fatal("a generated key should close the form, then report the key")
	}
	if _, ok := steps[0]().(popMsg); !ok {
		t.Error("the form did not close")
	}
	msg, ok := steps[1]().(keyGeneratedMsg)
	if !ok || msg.key.PrivateKeyPath != filepath.Join(dir, "id_ed25519") {
		t.Fatalf("reported %+v", msg.key)
	}
	if msg.key.Algorithm != string(keys.AlgorithmEd25519) {
		t.Errorf("algorithm = %q", msg.key.Algorithm)
	}
}

// RSA takes its bit size and its comment from separate fields, so a key can
// have both.
func TestGenerate_RSABitSizeAndComment(t *testing.T) {
	m := genChoose(t, newGenerateModel(t.TempDir()), genAlgo, "right")
	m = genSet(t, m, genComment, "me@host")
	m = genSet(t, m, genBits, "3072")
	m = genSet(t, m, genPass, "secret")
	m = genSet(t, m, genConfirm, "secret")
	_, cmd := m.submit()
	res, ok := keysFormResult(t, cmd).(generateResultMsg)
	if !ok || res.err != nil {
		t.Fatalf("generate failed: %v", res.err)
	}
	if res.key.BitSize != 3072 || res.key.Comment != "me@host" {
		t.Fatalf("bit size = %d, comment = %q", res.key.BitSize, res.key.Comment)
	}
}

func TestGenerate_RSABitSizeOutOfRange(t *testing.T) {
	for _, tt := range []struct{ bits, want string }{
		{"1024", "at least 2048"},
		{"100000", "at most 16384"},
	} {
		m := genChoose(t, newGenerateModel(t.TempDir()), genAlgo, "right")
		m = genSet(t, m, genBits, tt.bits)
		got, cmd := m.submit()
		if cmd != nil {
			t.Fatalf("%s bits must be refused before generation starts", tt.bits)
		}
		if !strings.Contains(got.form.Error(genBits), tt.want) {
			t.Errorf("%s bits: error = %q, want %q", tt.bits, got.form.Error(genBits), tt.want)
		}
	}
}

// A failure the app blames on a field shows under it, and the form stays open.
func TestGenerate_FailuresShowUnderTheirField(t *testing.T) {
	dir := t.TempDir()
	if _, err := keys.GenerateKeys(dir, keys.GenerateOptions{
		Algorithm: keys.AlgorithmEd25519, Filename: "id_dup", AllowEmptyPassphrase: true,
	}); err != nil {
		t.Fatalf("setup key: %v", err)
	}
	m := genChoose(t, newGenerateModel(dir), genEmpty, "space")

	got, cmd := genRun(t, genSet(t, m, genName, "id_dup"))
	if cmd != nil || !strings.Contains(got.form.Error(genName), "already exists") {
		t.Errorf("duplicate name: error = %q", got.form.Error(genName))
	}
	got, cmd = genRun(t, genSet(t, m, genDir, filepath.Join(dir, "nope")))
	if cmd != nil || !strings.Contains(got.form.Error(genDir), "no such directory") {
		t.Errorf("missing directory: error = %q", got.form.Error(genDir))
	}
}
