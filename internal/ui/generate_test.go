package ui

import (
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

// genType navigates to a text field by index (1..inCount) and types a value.
func genType(m generateModel, field int, val string) generateModel {
	for m.focused < field {
		m = m.moveFocus(1)
	}
	for m.focused > field {
		m = m.moveFocus(-1)
	}
	m, _ = m.update(k(val))
	return m
}

func TestGenerate_FilenameRequired(t *testing.T) { // §7.5
	m := newGenerateModel(t.TempDir())
	got, _ := m.submit()
	if got.formErr == nil || !strings.Contains(got.formErr.Error(), "filename is required") {
		t.Fatalf("expected filename error; got %v", got.formErr)
	}
}

func TestGenerate_PassphraseMismatch(t *testing.T) { // §7.6
	m := newGenerateModel(t.TempDir())
	m = genType(m, inFilename+1, "id_x")
	m = genType(m, inPass+1, "aaa")
	m = genType(m, inPassConf+1, "bbb")
	got, _ := m.submit()
	if got.formErr == nil || !strings.Contains(got.formErr.Error(), "do not match") {
		t.Fatalf("expected passphrase mismatch; got %v", got.formErr)
	}
}

func TestGenerate_EmptyPassphraseRequiresToggle(t *testing.T) { // §7.7
	m := newGenerateModel(t.TempDir())
	m = genType(m, inFilename+1, "id_x")
	got, _ := m.submit()
	if got.formErr == nil || !strings.Contains(got.formErr.Error(), "Allow empty passphrase") {
		t.Fatalf("expected allow-empty hint; got %v", got.formErr)
	}
}

func TestGenerate_RSALabelChanges(t *testing.T) { // §7.2
	m := newGenerateModel(t.TempDir())
	if strings.Contains(m.view(), "Bit size") {
		t.Fatal("Ed25519 has no bit size to choose")
	}
	m = m.toggleCurrent("right") // focused 0 = algo -> rsa
	if !strings.Contains(m.view(), "Bit size") {
		t.Fatal("RSA view should offer a bit size field")
	}
}

// generateResult drives the async generation: it runs the batch that submit()
// returns and extracts the generateResultMsg produced by the generation cmd.
func generateResult(t *testing.T, cmd tea.Cmd) generateResultMsg {
	t.Helper()
	if cmd == nil {
		t.Fatal("submit returned a nil command")
	}
	msg := cmd()
	if r, ok := msg.(generateResultMsg); ok {
		return r
	}
	batch, ok := msg.(tea.BatchMsg)
	if !ok {
		t.Fatalf("expected batch or generateResultMsg, got %T", msg)
	}
	for _, c := range batch {
		if c == nil {
			continue
		}
		if r, ok := c().(generateResultMsg); ok {
			return r
		}
	}
	t.Fatal("no generateResultMsg in batch")
	return generateResultMsg{}
}

func TestGenerate_Ed25519Creates(t *testing.T) { // §7.8
	dir := t.TempDir()
	m := newGenerateModel(dir)
	m = genType(m, inFilename+1, "id_test1")
	// move to allow-empty toggle (last field) and enable it
	for m.focused != fieldCount-1 {
		m = m.moveFocus(1)
	}
	m = m.toggleCurrent(" ")
	if !m.allowEmpty {
		t.Fatal("allow-empty toggle did not enable")
	}
	got, cmd := m.submit()
	if got.formErr != nil {
		t.Fatalf("generate failed: %v", got.formErr)
	}
	if !got.submitting {
		t.Fatal("submit should mark the model as submitting")
	}
	// Feed the async result back into the model; success emits keyGeneratedMsg.
	got, cmd = got.update(generateResult(t, cmd))
	if got.submitting {
		t.Fatal("submitting should be cleared after the result arrives")
	}
	var msg keyGeneratedMsg
	var closed bool
	for _, c := range runCmd(cmd).(tea.BatchMsg) {
		switch v := runCmd(c).(type) {
		case keyGeneratedMsg:
			msg = v
		case popMsg:
			closed = true
		}
	}
	if !closed || msg.key.PrivateKeyPath == "" {
		t.Fatalf("a generated key closes the form and reports the key; closed=%v key=%+v", closed, msg.key)
	}
	if msg.key.Algorithm != string(keys.AlgorithmEd25519) {
		t.Fatalf("algorithm = %q", msg.key.Algorithm)
	}
	if _, err := keys.Parse(dir); err != nil {
		t.Fatalf("generated key not parseable: %v", err)
	}
}

// §7.9: RSA takes its bit size and its comment from separate fields, so a key
// can have both.
func TestGenerate_RSABitSizeAndComment(t *testing.T) {
	dir := t.TempDir()
	m := newGenerateModel(dir)
	m = m.toggleCurrent("right") // -> rsa
	m = genType(m, inFilename+1, "id_rsa4096")
	m = genType(m, inComment+1, "me@host")
	m = genType(m, inBits+1, "4096")
	m = genType(m, inPass+1, "secret")
	m = genType(m, inPassConf+1, "secret")
	got, cmd := m.submit()
	if got.formErr != nil {
		t.Fatalf("generate failed: %v", got.formErr)
	}
	res := generateResult(t, cmd)
	if res.err != nil {
		t.Fatalf("generate failed: %v", res.err)
	}
	if res.key.BitSize != 4096 {
		t.Fatalf("bit size = %d, want 4096", res.key.BitSize)
	}
	if res.key.Comment != "me@host" {
		t.Fatalf("comment = %q, want me@host", res.key.Comment)
	}
}

func TestGenerate_RSABitSizeOutOfRange(t *testing.T) { // §7.10
	for _, tt := range []struct{ bits, want string }{
		{"1024", "at least 2048"},
		{"100000", "at most 16384"},
	} {
		m := newGenerateModel(t.TempDir())
		m = m.toggleCurrent("right") // -> rsa
		m = genType(m, inFilename+1, "id_rsa_x")
		m = genType(m, inBits+1, tt.bits)
		m = genType(m, inPass+1, "secret")
		m = genType(m, inPassConf+1, "secret")
		got, cmd := m.submit()
		if cmd != nil {
			t.Fatalf("%s bits must be refused before generation starts", tt.bits)
		}
		if got.formErr == nil || !strings.Contains(got.formErr.Error(), tt.want) {
			t.Errorf("%s bits: got %v, want %q", tt.bits, got.formErr, tt.want)
		}
	}
}

func TestGenerate_DuplicateFilename(t *testing.T) { // §7.11
	dir := t.TempDir()
	if _, err := keys.GenerateKeys(dir, keys.GenerateOptions{
		Algorithm: keys.AlgorithmEd25519, Filename: "id_dup", AllowEmptyPassphrase: true,
	}); err != nil {
		t.Fatalf("setup key: %v", err)
	}
	m := newGenerateModel(dir)
	m = genType(m, inFilename+1, "id_dup")
	for m.focused != fieldCount-1 {
		m = m.moveFocus(1)
	}
	m = m.toggleCurrent(" ") // allow empty
	got, cmd := m.submit()
	got, _ = got.update(generateResult(t, cmd))
	if got.formErr == nil || !strings.Contains(got.formErr.Error(), "already exists") {
		t.Fatalf("expected already-exists error; got %v", got.formErr)
	}
}

func TestGenerate_AlgoToggle(t *testing.T) { // §7.1
	m := newGenerateModel(t.TempDir())
	if m.algoIdx != 0 {
		t.Fatalf("initial algo = %d", m.algoIdx)
	}
	m = m.toggleCurrent("right")
	if algorithms[m.algoIdx] != keys.AlgorithmRSA {
		t.Fatalf("after right, algo = %v", algorithms[m.algoIdx])
	}
	m = m.toggleCurrent("left")
	if algorithms[m.algoIdx] != keys.AlgorithmEd25519 {
		t.Fatalf("after left, algo = %v", algorithms[m.algoIdx])
	}
}
