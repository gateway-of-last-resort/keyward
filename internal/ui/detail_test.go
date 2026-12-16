package ui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

// TestDeleteKey_PublicOnly deletes a public-only key (empty private path): the
// public file is removed, and the emitted keyDeletedMsg carries the public path
// as identity rather than an empty string.
func TestDeleteKey_PublicOnly(t *testing.T) {
	dir := t.TempDir()
	pub := filepath.Join(dir, "orphan.pub")
	if err := os.WriteFile(pub, []byte("ssh-ed25519 AAAA orphan\n"), 0644); err != nil {
		t.Fatal(err)
	}
	k := keys.Key{PublicKeyPath: pub, IsPublicOnly: true}

	del, ok := runCmd(deleteKeyCmd(k)).(keyDeletedMsg)
	if !ok {
		t.Fatalf("want keyDeletedMsg")
	}
	if del.path != pub {
		t.Errorf("keyDeletedMsg.path = %q, want %q", del.path, pub)
	}
	if _, err := os.Stat(pub); !os.IsNotExist(err) {
		t.Error("public key file not removed")
	}
}

// TestDeleteKey_LeavesNothingOnDisk is the regression test for the reported bug:
// deleting a key whose private half could not be parsed removed only the .pub and
// left the private file behind, and because keys.Parse needs the .pub to discover
// such a file, it then became invisible. Asserting the directory is empty rather
// than stat-ing individual paths also covers .bak siblings.
func TestDeleteKey_LeavesNothingOnDisk(t *testing.T) {
	junk := []byte("JUNK BEFORE HEADER\n-----BEGIN OPENSSH PRIVATE KEY-----\nnot base64\n")

	tests := []struct {
		name         string
		private      []byte
		extraFiles   []string
		wantUnparsed bool
	}{
		{name: "unparseable private half", private: junk, wantUnparsed: true},
		{
			name:         "unparseable private half with stale backups",
			private:      junk,
			extraFiles:   []string{"id_x.bak", "id_x.pub.bak"},
			wantUnparsed: true,
		},
		{name: "public only", private: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeKeyPair(t, dir, "id_x", tt.private)
			for _, name := range tt.extraFiles {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("stale\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}

			ks, err := keys.Parse(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(ks) != 1 {
				t.Fatalf("Parse found %d keys, want 1", len(ks))
			}
			// Pin the precondition so the test cannot silently go vacuous if Parse
			// starts representing this state differently.
			if tt.wantUnparsed {
				if ks[0].PrivateKeyPath != "" {
					t.Fatalf("PrivateKeyPath = %q, want empty", ks[0].PrivateKeyPath)
				}
				if ks[0].UnparsedPrivatePath == "" {
					t.Fatal("UnparsedPrivatePath is empty, want the junk file")
				}
			}

			msg := runCmd(deleteKeyCmd(ks[0]))
			del, ok := msg.(keyDeletedMsg)
			if !ok {
				t.Fatalf("got %T (%v), want keyDeletedMsg", msg, msg)
			}
			if del.path != ks[0].IdentityPath() {
				t.Errorf("keyDeletedMsg.path = %q, want %q", del.path, ks[0].IdentityPath())
			}

			left, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(left) != 0 {
				var names []string
				for _, e := range left {
					names = append(names, e.Name())
				}
				t.Errorf("files left behind: %v", names)
			}
			// The old bug left a file Parse could not see, so "gone" and "invisible"
			// must be asserted separately.
			after, err := keys.Parse(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(after) != 0 {
				t.Errorf("Parse still finds %d keys", len(after))
			}
		})
	}
}

// TestKeyDeleted_RemovesCorrectPublicOnly ensures deletion targets the identified
// key, not the first public-only entry (which all shared an empty private path).
func TestKeyDeleted_RemovesCorrectPublicOnly(t *testing.T) {
	a := keys.Key{PublicKeyPath: "/ssh/a.pub", IsPublicOnly: true}
	b := keys.Key{PublicKeyPath: "/ssh/b.pub", IsPublicOnly: true}
	m := Model{active: ScreenKeys, keys: []keys.Key{a, b}, sshDir: "/ssh"}
	m.keyList = newKeyListModel(m.keys, nil, "/ssh")

	next, _ := m.Update(keyDeletedMsg{path: b.IdentityPath()})
	m = next.(Model)

	if len(m.keys) != 1 || m.keys[0].IdentityPath() != a.IdentityPath() {
		t.Fatalf("wrong key removed; remaining = %+v", m.keys)
	}
}

// usableDetail is the details of k with an ssh-agent and a clipboard at hand.
func usableDetail(k keys.Key) keyDetailModel {
	return detailWith(k, app.Agent{Available: true}, app.ClipboardSystem)
}

// detailWith is the details of k as the root would open them.
func detailWith(k keys.Key, agent app.Agent, clip app.ClipboardKind) keyDetailModel {
	d := &appData{keys: []keys.Key{k}, agent: agent, clip: clip}
	return newKeyDetailModel(k, nil, nil, false).refresh(d).(keyDetailModel)
}

// openedBy is the layer cmd asks the root to push, or nil.
func openedBy(cmd tea.Cmd) screen {
	if p, ok := runCmd(cmd).(pushMsg); ok {
		return p.layer
	}
	return nil
}

// formKeys gives a layer the keys one at a time and returns it with the last
// command.
func formKeys[T screen](s T, presses ...string) (T, tea.Cmd) {
	var cmd tea.Cmd
	for _, p := range presses {
		var next screen
		next, cmd = s.handle(k(p))
		s = next.(T)
	}
	return s, cmd
}

// busyLabel is the label of the operation cmd starts, "" when it starts none.
// The operation itself is not run.
func busyLabel(cmd tea.Cmd) string {
	seq, ok := sequence(runCmd(cmd))
	if !ok || len(seq) != 2 {
		return ""
	}
	busy, _ := seq[0]().(busyMsg)
	return busy.label
}

// detailValue is what the details show next to label.
func detailValue(view, label string) string {
	for _, line := range strings.Split(stripANSI(view), "\n") {
		if _, rest, ok := strings.Cut(line, " "+label+" "); ok {
			value, _, _ := strings.Cut(strings.TrimSpace(rest), "  ")
			return value
		}
	}
	return ""
}

var usableKey = keys.Key{
	PrivateKeyPath: "/ssh/id_ok", PublicKeyPath: "/ssh/id_ok.pub",
	Algorithm: "ssh-ed25519", BitSize: 256, Fingerprint: "SHA256:ok", HasPassphrase: true,
}

// TestDetail_AgentAndRotateRequireUsablePrivateKey pins the guards on 'A' and 'r'.
// Both used to run for any key with a fingerprint, which a public-only key has
// (read off its .pub), so the agent path failed with "open : no such file".
func TestDetail_AgentAndRotateRequireUsablePrivateKey(t *testing.T) {
	publicOnly := keys.Key{
		PublicKeyPath: "/ssh/id_pub.pub", IsPublicOnly: true, Fingerprint: "SHA256:pub",
	}
	unparsed := keys.Key{
		UnparsedPrivatePath: "/ssh/id_junk", PublicKeyPath: "/ssh/id_junk.pub",
		Fingerprint: "SHA256:junk",
	}

	tests := []struct {
		name    string
		key     keys.Key
		allowed bool
	}{
		{name: "usable private key", key: usableKey, allowed: true},
		{name: "public only", key: publicOnly},
		{name: "unparseable private half", key: unparsed},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := usableDetail(tt.key)
			hints := hintsOf(m.bindings())

			_, cmd := m.update(k("A"))
			if _, got := openedBy(cmd).(agentForm); got != tt.allowed {
				t.Errorf("A: opened the form = %v, want %v", got, tt.allowed)
			}
			if got := strings.Contains(hints, "A add to agent"); got != tt.allowed {
				t.Errorf("hint offers the agent = %v, want %v", got, tt.allowed)
			}

			_, cmd = m.update(k("r"))
			if _, got := openedBy(cmd).(rotateFormModel); got != tt.allowed {
				t.Errorf("r: opened the form = %v, want %v", got, tt.allowed)
			}
			if msg, ok := runCmd(cmd).(statusMsg); !tt.allowed && (!ok || msg.level != statusNotice) {
				t.Errorf("r: want a notice saying why, got %#v", runCmd(cmd))
			}
		})
	}
}

// TestKeyMetaUpdated_MatchesByIdentity: the handler used to find the edited key by
// raw PrivateKeyPath, so two keys without one both matched the first entry and the
// detail screen was rebuilt from the wrong key.
func TestKeyMetaUpdated_MatchesByIdentity(t *testing.T) {
	first := keys.Key{PublicKeyPath: "/ssh/a.pub", IsPublicOnly: true, Fingerprint: "SHA256:a"}
	second := keys.Key{
		UnparsedPrivatePath: "/ssh/b", PublicKeyPath: "/ssh/b.pub", Fingerprint: "SHA256:b",
	}

	st := storage.Store{Keys: map[string]storage.KeyMetadata{}}
	m := Model{active: ScreenKeys, keys: []keys.Key{first, second}, store: &st, sshDir: "/ssh"}
	m = m.push(ScreenKeys, newKeyDetailModel(second, nil, nil, false))

	next, _ := m.Update(keyMetaUpdatedMsg{key: second, tags: []string{"work"}, note: "n"})
	m = next.(Model)

	d := topIs[keyDetailModel](t, m)
	if got := d.key.IdentityPath(); got != second.IdentityPath() {
		t.Errorf("detail shows %q, want %q", got, second.IdentityPath())
	}
	if d.meta == nil || d.meta.Note != "n" {
		t.Errorf("detail metadata = %+v, want the note just saved", d.meta)
	}
}

// Rotation generates only Ed25519 and RSA keys, so for any other algorithm 'r'
// must not open the form (it failed every time) and the hint must not offer it.
func TestDetail_RotateOnlyForSupportedAlgorithms(t *testing.T) {
	tests := []struct {
		algorithm string
		want      bool
	}{
		{"ssh-ed25519", true},
		{"ssh-rsa", true},
		{"ecdsa-sha2-nistp256", false},
		{"ssh-dss", false},
	}
	for _, tt := range tests {
		t.Run(tt.algorithm, func(t *testing.T) {
			key := keys.Key{PrivateKeyPath: "/ssh/id_x", PublicKeyPath: "/ssh/id_x.pub", Algorithm: tt.algorithm, Fingerprint: "SHA256:x"}
			m := usableDetail(key)
			_, cmd := m.update(k("r"))
			if _, got := openedBy(cmd).(rotateFormModel); got != tt.want {
				t.Errorf("rotate form opened = %v, want %v", got, tt.want)
			}
			if got := strings.Contains(hintsOf(m.bindings()), "r rotate"); got != tt.want {
				t.Errorf("hint offers rotate = %v, want %v", got, tt.want)
			}
		})
	}
}

// 'A' opens the passphrase form for an encrypted key, adds an unencrypted one
// at once and only explains itself for a key the agent already has.
func TestDetail_AddToAgent(t *testing.T) {
	plain := usableKey
	plain.HasPassphrase = false

	_, cmd := usableDetail(usableKey).update(k("A"))
	if _, ok := openedBy(cmd).(agentForm); !ok {
		t.Error("an encrypted key should open the passphrase form")
	}

	_, cmd = usableDetail(plain).update(k("A"))
	if got := busyLabel(cmd); got != "adding id_ok to ssh-agent" {
		t.Errorf("an unencrypted key should be added at once, busy label = %q", got)
	}

	loaded := detailWith(usableKey, app.Agent{
		Available: true, Loaded: map[string]bool{usableKey.Fingerprint: true},
	}, app.ClipboardSystem)
	_, cmd = loaded.update(k("A"))
	if msg, ok := runCmd(cmd).(statusMsg); !ok || msg.level != statusNotice {
		t.Errorf("a loaded key should only get a notice, got %#v", runCmd(cmd))
	}
}

// A failed rotation leaves the form up and hands the error to the root, which
// puts it under the field it blames; a finished one closes the form.
func TestDetail_RotationOutcome(t *testing.T) {
	form := newRotateForm(usableKey, nil).setSize(78, 20).(rotateFormModel)

	failed := errMsg{errors.New("disk full")}
	next, cmd := form.handle(detailResultMsg{failed})
	if got := runCmd(cmd); got != failed {
		t.Errorf("want the root to hear the error, got %#v", got)
	}

	taker := next.(fieldErrorTaker)
	marked, took := taker.fieldError(app.FieldPassphrase, errors.New("too short"))
	if !took || !strings.Contains(marked.view(), "✗ too short") {
		t.Errorf("want the error under the field:\n%s", marked.view())
	}
	if _, took := taker.fieldError(app.FieldDirectory, errors.New("x")); took {
		t.Error("the form has no directory field to put an error under")
	}

	_, cmd = form.handle(detailResultMsg{keyRotatedMsg{}})
	seq, ok := sequence(runCmd(cmd))
	if !ok || len(seq) != 2 {
		t.Fatalf("success should close the form and report, got %#v", runCmd(cmd))
	}
	if _, ok := seq[0]().(popMsg); !ok {
		t.Error("the form should close first")
	}
	if _, ok := seq[1]().(keyRotatedMsg); !ok {
		t.Error("then the root hears the result")
	}
}

// metaSaved is what the metadata form sends to the root when it is submitted.
func metaSaved(t *testing.T, cmd tea.Cmd) keyMetaUpdatedMsg {
	t.Helper()
	seq, ok := sequence(runCmd(cmd))
	if !ok || len(seq) != 2 {
		t.Fatalf("submit should close the form and save, got %#v", runCmd(cmd))
	}
	msg, ok := seq[1]().(keyMetaUpdatedMsg)
	if !ok {
		t.Fatalf("submit should emit keyMetaUpdatedMsg, got %T", seq[1]())
	}
	return msg
}

func TestDetail_MetadataForm(t *testing.T) {
	_, cmd := usableDetail(usableKey).update(k("e"))
	form, ok := openedBy(cmd).(metaFormModel)
	if !ok {
		t.Fatalf("'e' should open the metadata form, got %#v", runCmd(cmd))
	}
	form = form.setSize(98, 30).(metaFormModel)
	_, cmd = formKeys(form, "right", " ", "down", "hello", "down", "enter")
	msg := metaSaved(t, cmd)
	if len(msg.tags) != 1 || msg.tags[0] != predefinedTags[1] {
		t.Errorf("tags = %v, want [%s]", msg.tags, predefinedTags[1])
	}
	if msg.note != "hello" {
		t.Errorf("note = %q, want %q", msg.note, "hello")
	}
}

func TestDetail_MetadataKeepsTagsItDoesNotOffer(t *testing.T) {
	meta := &storage.KeyMetadata{Tags: []string{"work", "restored"}, Note: "n"}
	_, cmd := formKeys(newMetaForm(usableKey, meta), "down", "down", "enter")
	if got := metaSaved(t, cmd).tags; !slices.Equal(got, meta.Tags) {
		t.Errorf("tags = %v, want %v", got, meta.Tags)
	}
}

func TestDetail_EnterInNoteStartsALine(t *testing.T) {
	form, _ := formKeys(newMetaForm(usableKey, nil), "down", "one", "enter", "two")
	if got := form.form.Value(detailFieldNote); got != "one\ntwo" || form.form.Focused() != detailFieldNote {
		t.Errorf("note = %q with focus on %q", got, form.form.Focused())
	}
}

// Unknown values are a dash, never a zero or a "no" the file did not say.
func TestDetail_UnknownValues(t *testing.T) {
	tests := []struct {
		name string
		key  keys.Key
		want map[string]string
		mark string
	}{
		{
			name: "unrecognized private file",
			key:  keys.Key{UnparsedPrivatePath: "/ssh/id_junk"},
			want: map[string]string{
				"Algorithm": "-", "Bit size": "-", "Passphrase": "-", "ssh-agent": "-",
				"Comment": "-", "Fingerprint": "-", "Modified": "-",
				"Private path": "/ssh/id_junk", "Public path": "-",
			},
			mark: "(not recognized)",
		},
		{
			name: "certificate",
			key: keys.Key{
				PublicKeyPath: "/ssh/id_x-cert.pub", IsPublicOnly: true,
				Algorithm: "ssh-ed25519-cert-v01@openssh.com", Fingerprint: "SHA256:c",
			},
			want: map[string]string{
				"Algorithm": "ed25519-cert", "Bit size": "-", "Passphrase": "-",
				"Private path": "-", "Tags": "none", "Last rotated": "-",
			},
			mark: "(certificate)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := usableDetail(tt.key).setSize(100, 40).(keyDetailModel)
			out := d.view()
			for label, want := range tt.want {
				if got := detailValue(out, label); got != want {
					t.Errorf("%s = %q, want %q", label, got, want)
				}
			}
			if !strings.Contains(out, tt.mark) {
				t.Errorf("view lacks %q:\n%s", tt.mark, out)
			}
		})
	}
}

// Without an agent or a clipboard the keys are not offered, the row says why,
// and a press explains.
func TestDetail_WithoutAgentOrClipboard(t *testing.T) {
	const note = "SSH_AUTH_SOCK is not set"
	d := detailWith(usableKey, app.Agent{Note: note}, app.ClipboardNone)
	d = d.setSize(78, 30).(keyDetailModel)

	hints := hintsOf(d.bindings())
	if strings.Contains(hints, "A add to agent") || strings.Contains(hints, "c copy") {
		t.Errorf("hints offer what cannot be done: %q", hints)
	}
	if got := detailValue(d.view(), "ssh-agent"); got != "not available ("+note+")" {
		t.Errorf("ssh-agent row = %q", got)
	}
	missing := agentMissing(app.Agent{Note: note})
	for key, want := range map[string]string{"A": missing, "c": app.ErrNoClipboard.Error()} {
		_, cmd := d.update(k(key))
		if msg, ok := runCmd(cmd).(statusMsg); !ok || msg.text != want {
			t.Errorf("%s: got %#v, want the notice %q", key, runCmd(cmd), want)
		}
	}
}

func TestDetail_CopySendsThePublicKey(t *testing.T) {
	pub := filepath.Join(t.TempDir(), "id_c.pub")
	if err := os.WriteFile(pub, []byte("ssh-ed25519 AAAA me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, cmd := usableDetail(keys.Key{PublicKeyPath: pub, IsPublicOnly: true}).update(k("c"))
	msg, ok := runCmd(cmd).(copyMsg)
	if !ok || msg.err != nil || msg.text != "ssh-ed25519 AAAA me" {
		t.Errorf("got %#v", msg)
	}
}

// 'd' asks the question the key list asks.
func TestDetail_DeleteAsks(t *testing.T) {
	_, cmd := usableDetail(usableKey).update(k("d"))
	msg, ok := runCmd(cmd).(confirmMsg)
	if !ok || msg.question != deleteKeyQuestion(usableKey) {
		t.Errorf("got %#v", runCmd(cmd))
	}
}

// The scroll is recomputed when the window changes size.
func TestDetail_ScrollFollowsTheWindow(t *testing.T) {
	d := usableDetail(usableKey).setSize(78, 8).(keyDetailModel)
	full := len(d.bodyLines())

	d, _ = d.update(k("G"))
	// Two of the 8 rows are the footer.
	if want := full - 6; d.scroll != want {
		t.Fatalf("G: scroll = %d, want %d", d.scroll, want)
	}
	shown := strings.Split(stripANSI(d.view()), "\n")
	position := fmt.Sprintf("%d–%d of %d", full-5, full, full)
	if len(shown) != 8 || shown[6] != "" || strings.TrimSpace(shown[7]) != position {
		t.Errorf("want 6 rows, an empty line and %q:\n%s", position, d.view())
	}

	if !strings.Contains(hintsOf(d.bindings()), "↑/↓ scroll") {
		t.Errorf("hints of a part view: %q", hintsOf(d.bindings()))
	}

	grown := d.setSize(78, full).(keyDetailModel)
	if strings.Contains(hintsOf(grown.bindings()), "scroll") {
		t.Errorf("hints of a whole view: %q", hintsOf(grown.bindings()))
	}
	if grown.scroll != 0 || len(strings.Split(grown.view(), "\n")) != full {
		t.Errorf("a body that fits should not scroll: scroll = %d", grown.scroll)
	}
	shrunk := grown.setSize(78, 8).(keyDetailModel)
	if !strings.Contains(shrunk.view(), "1–6 of") {
		t.Errorf("want the top after growing and shrinking:\n%s", shrunk.view())
	}
}

// While the config cannot be read, which hosts use a key is unknown, even for
// a default name.
func TestDetail_HostsUnknownWithoutAReadableConfig(t *testing.T) {
	key := usableKey
	key.PrivateKeyPath = "/ssh/id_ed25519"
	d := &appData{keys: []keys.Key{key}, cfgErr: errors.New("permission denied")}
	m := newKeyDetailModel(key, nil, nil, false).refresh(d).(keyDetailModel)
	if got := detailValue(m.setSize(100, 40).(keyDetailModel).view(), "Hosts"); got != "-" {
		t.Errorf("Hosts = %q, want -", got)
	}
}

// A form over a key says which key, however long the SSH directory is.
func TestDetail_FormTitlesNameTheKey(t *testing.T) {
	key := usableKey
	key.PrivateKeyPath = "/" + strings.Repeat("deep/", 40) + "id_ok"
	for name, form := range map[string]screen{
		"rotate":   newRotateForm(key, nil),
		"metadata": newMetaForm(key, nil),
	} {
		title, _, _ := strings.Cut(stripANSI(form.setSize(78, 20).view()), "\n")
		if !strings.Contains(title, " id_ok ") {
			t.Errorf("%s: title %q does not name the key", name, title)
		}
	}
}

// The details are one column in the same order at any width.
func TestDetail_OneColumnInAFixedOrder(t *testing.T) {
	labels := []string{
		"Algorithm", "Bit size", "Comment", "Fingerprint", "Passphrase", "ssh-agent",
		"Modified", "Private path", "Public path", "Hosts", "Tags", "Note", "Last rotated",
	}
	for _, width := range []int{78, 198} {
		d := usableDetail(usableKey).setSize(width, 60).(keyDetailModel)
		var got []string
		lines := strings.Split(stripANSI(d.view()), "\n")
		if !strings.Contains(lines[0], " "+detailName(usableKey)+" ") || strings.ContainsAny(lines[0], `/\~`) {
			t.Errorf("width %d: title %q, want the key's name without its path", width, lines[0])
		}
		for _, line := range lines {
			for _, label := range labels {
				if strings.HasPrefix(line, " "+label+" ") {
					got = append(got, label)
				}
			}
		}
		if !slices.Equal(got, labels) {
			t.Errorf("width %d: rows %v, want %v", width, got, labels)
		}
	}
}
