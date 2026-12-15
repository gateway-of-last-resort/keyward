package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

// TestRotateBitSize_ClampsWeakRSA covers the fix that lets an audit-flagged weak
// RSA key actually rotate: the size is clamped up to 4096 for RSA (preserving an
// already-strong size), and ignored for other algorithms.
func TestRotateBitSize_ClampsWeakRSA(t *testing.T) {
	cases := []struct {
		algo string
		in   int
		want int
	}{
		{"ssh-rsa", 1024, 4096},
		{"ssh-rsa", 2048, 4096},
		{"ssh-rsa", 4096, 4096},
		{"ssh-rsa", 8192, 8192},
		{"ssh-ed25519", 256, 256},
	}
	for _, c := range cases {
		if got := rotateBitSize(c.algo, c.in); got != c.want {
			t.Errorf("rotateBitSize(%q, %d) = %d, want %d", c.algo, c.in, got, c.want)
		}
	}
}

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

// TestDetail_AgentAndRotateRequireUsablePrivateKey pins the guards on 'A' and 'r'.
// Both used to run for any key with a fingerprint, which a public-only key has
// (read off its .pub), so the agent path failed with "open : no such file".
func TestDetail_AgentAndRotateRequireUsablePrivateKey(t *testing.T) {
	usable := keys.Key{
		PrivateKeyPath: "/ssh/id_ok", PublicKeyPath: "/ssh/id_ok.pub",
		Algorithm: "ssh-ed25519", Fingerprint: "SHA256:ok", HasPassphrase: true,
	}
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
		{name: "usable private key", key: usable, allowed: true},
		{name: "public only", key: publicOnly},
		{name: "unparseable private half", key: unparsed},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newKeyDetailModel(tt.key, nil, nil, false)

			agent, cmd := m.update(k("A"))
			if got := agent.addingAgent || cmd != nil; got != tt.allowed {
				t.Errorf("A: acted = %v, want %v", got, tt.allowed)
			}

			rot, _ := m.update(k("r"))
			if rot.confirmRotate != tt.allowed {
				t.Errorf("r: confirmRotate = %v, want %v", rot.confirmRotate, tt.allowed)
			}
		})
	}
}

// The agent passphrase must not stay in the model once it has been handed to the
// add-to-agent command (or the prompt was cancelled).
func TestDetail_AgentPassphraseClearedFromModel(t *testing.T) {
	key := keys.Key{
		PrivateKeyPath: "/ssh/id_ok", PublicKeyPath: "/ssh/id_ok.pub",
		Algorithm: "ssh-ed25519", Fingerprint: "SHA256:ok", HasPassphrase: true,
	}
	for _, last := range []string{"enter", "esc"} {
		m := newKeyDetailModel(key, nil, nil, false)
		m, _ = m.update(k("A"))
		m, _ = m.update(k("secret-pass"))
		m, _ = m.update(k(last))
		if got := m.agentPass.Value(); got != "" {
			t.Errorf("after %s the prompt still holds %q", last, got)
		}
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
	m := Model{active: ScreenDetail, keys: []keys.Key{first, second}, store: &st, sshDir: "/ssh"}
	m.keyDetail = newKeyDetailModel(first, nil, nil, false)

	next, _ := m.Update(keyMetaUpdatedMsg{key: second, tags: []string{"work"}, note: "n"})
	m = next.(Model)

	if got := m.keyDetail.key.IdentityPath(); got != second.IdentityPath() {
		t.Errorf("detail rebuilt from %q, want %q", got, second.IdentityPath())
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
			m := newKeyDetailModel(key, nil, nil, false)
			m, _ = m.update(k("r"))
			if m.confirmRotate != tt.want {
				t.Errorf("rotate form opened = %v, want %v", m.confirmRotate, tt.want)
			}
			m.confirmRotate = false
			if got := strings.Contains(m.hints(), "r rotate"); got != tt.want {
				t.Errorf("hint offers rotate = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDetail_EditMetadataSaveWithCtrlS(t *testing.T) { // §5.4/5.5
	kd := newKeyDetailModel(keys.Key{
		PrivateKeyPath: "/ssh/id_rsa", Algorithm: "ssh-rsa", Fingerprint: "SHA256:test",
	}, nil, nil, false)
	kd.width = 100
	kd, _ = kd.update(k("e")) // enter edit mode
	if !kd.editing {
		t.Fatal("'e' should enter edit mode")
	}
	kd, _ = kd.update(k("right")) // tag cursor -> predefinedTags[1]
	kd, _ = kd.update(k(" "))     // toggle that tag on
	kd, _ = kd.update(k("down"))  // move to note field
	if kd.editFocus != 1 {
		t.Fatalf("down should move focus to note; editFocus=%d", kd.editFocus)
	}
	kd, _ = kd.update(k("hello"))
	_, cmd := kd.update(k("ctrl+s"))
	msg, ok := runCmd(cmd).(keyMetaUpdatedMsg)
	if !ok {
		t.Fatalf("ctrl+s should emit keyMetaUpdatedMsg; got %T", runCmd(cmd))
	}
	if len(msg.tags) != 1 || msg.tags[0] != predefinedTags[1] {
		t.Fatalf("tags = %v, want [%s]", msg.tags, predefinedTags[1])
	}
	if msg.note != "hello" {
		t.Fatalf("note = %q, want %q", msg.note, "hello")
	}
}

// Guards the doc/impl divergence noted for checklist §5.5: Enter does NOT save
// metadata (it inserts a newline into the note); only ctrl+s saves.
func TestDetail_EnterDoesNotSaveMetadata(t *testing.T) {
	kd := newKeyDetailModel(keys.Key{
		PrivateKeyPath: "/ssh/id_rsa", Algorithm: "ssh-rsa", Fingerprint: "SHA256:test",
	}, nil, nil, false)
	kd.width = 100
	kd, _ = kd.update(k("e"))
	kd, _ = kd.update(k("down")) // focus note
	_, cmd := kd.update(k("enter"))
	if _, ok := runCmd(cmd).(keyMetaUpdatedMsg); ok {
		t.Fatal("enter in note field must not save metadata (use ctrl+s)")
	}
}

// 'A' on an encrypted key opens a passphrase prompt; empty enter errors, esc cancels.
func TestDetail_AddToAgentPromptsForPassphrase(t *testing.T) {
	kd := newKeyDetailModel(keys.Key{
		PrivateKeyPath: "/ssh/id", Fingerprint: "SHA256:x", HasPassphrase: true,
	}, nil, nil, false)
	kd.width = 100

	kd, cmd := kd.update(k("A"))
	if !kd.addingAgent {
		t.Fatal("'A' on an encrypted key should open the passphrase prompt")
	}
	if cmd != nil {
		t.Fatal("no command should run until the passphrase is entered")
	}

	kd, _ = kd.update(k("enter")) // empty passphrase
	if kd.agentPassErr == "" {
		t.Fatal("empty passphrase should set an error")
	}

	kd, _ = kd.update(k("esc"))
	if kd.addingAgent {
		t.Fatal("esc should cancel the prompt")
	}
}

// 'A' on an unencrypted key issues the add command directly (no prompt).
func TestDetail_AddToAgentNoPassphrase(t *testing.T) {
	kd := newKeyDetailModel(keys.Key{
		PrivateKeyPath: "/ssh/id", Fingerprint: "SHA256:x", HasPassphrase: false,
	}, nil, nil, false)
	kd.width = 100

	kd, cmd := kd.update(k("A"))
	if kd.addingAgent {
		t.Fatal("an unencrypted key should not open a prompt")
	}
	if cmd == nil {
		t.Fatal("'A' should return an add-to-agent command")
	}
}

// 'A' on a key already in the agent is a no-op.
func TestDetail_AddToAgentAlreadyLoaded(t *testing.T) {
	kd := newKeyDetailModel(keys.Key{
		PrivateKeyPath: "/ssh/id", Fingerprint: "SHA256:x", HasPassphrase: true,
	}, nil, nil, true)
	kd.width = 100

	kd, cmd := kd.update(k("A"))
	if kd.addingAgent || cmd != nil {
		t.Fatal("'A' on an already-loaded key should do nothing")
	}
}

// The copied line goes into a terminal, where an escape sequence in the
// comment would run just as it would on screen.
func TestPubKeyForClipboard(t *testing.T) {
	in := "ssh-ed25519 AAAA key\x1b]52;c;cHduZWQ=\x07@host\r\n"
	if got := pubKeyForClipboard([]byte(in)); got != "ssh-ed25519 AAAA key]52;c;cHduZWQ=@host" {
		t.Errorf("got %q", got)
	}
}
