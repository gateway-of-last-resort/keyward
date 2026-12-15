package ui

// Headless TUI tests. They drive the Bubble Tea sub-models' update/view methods
// directly with synthesised key messages and assert on the resulting state;
// no terminal is involved. Each test maps to one or more items from
// docs/manual-testing.md; the section numbers are referenced in test names.

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/crypto/ssh"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/knownhosts"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

// k builds a tea.KeyMsg whose String() matches what the update funcs switch on.
func k(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "shift+tab":
		return tea.KeyMsg{Type: tea.KeyShiftTab}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "left":
		return tea.KeyMsg{Type: tea.KeyLeft}
	case "right":
		return tea.KeyMsg{Type: tea.KeyRight}
	case "backspace":
		return tea.KeyMsg{Type: tea.KeyBackspace}
	case "space", " ":
		return tea.KeyMsg{Type: tea.KeySpace}
	case "ctrl+s":
		return tea.KeyMsg{Type: tea.KeyCtrlS}
	default:
		return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
	}
}

// writeDummyBackups creates placeholder backup files in dir (newest behaviour
// is irrelevant for bounds testing: only the count and ordering matter).
func writeDummyBackups(dir string, names ...string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0600); err != nil {
			return err
		}
	}
	return nil
}

// runCmd executes a tea.Cmd and returns its message (nil for a nil cmd).
func runCmd(cmd tea.Cmd) tea.Msg {
	if cmd == nil {
		return nil
	}
	return cmd()
}

// sendRoot feeds a key into the root Model and, if the resulting command is a
// single navigateMsg, applies it so the active screen actually switches.
// applyCmd runs cmd (one level of a batch) and feeds each resulting message back
// into m. Commands those updates return are dropped: the fade timer sleeps for
// statusTimeout and no test needs it to fire.
func applyCmd(m Model, cmd tea.Cmd) Model {
	msgs := []tea.Msg{runCmd(cmd)}
	if batch, ok := msgs[0].(tea.BatchMsg); ok {
		msgs = msgs[:0]
		for _, c := range batch {
			msgs = append(msgs, runCmd(c))
		}
	}
	for _, msg := range msgs {
		if msg != nil {
			next, _ := m.Update(msg)
			m = next.(Model)
		}
	}
	return m
}

func sendRoot(t *testing.T, m Model, key string) (Model, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(k(key))
	m = next.(Model)
	if cmd != nil {
		if nav, ok := cmd().(navigateMsg); ok {
			n2, _ := m.Update(nav)
			return n2.(Model), nil
		}
	}
	return m, cmd
}

// ── §3 global navigation ────────────────────────────────────────────────────

func TestNav_TabCyclesForward(t *testing.T) {
	m := Model{active: ScreenKeys}
	want := []Screen{ScreenAudit, ScreenConfig, ScreenGenerate, ScreenKnownHosts, ScreenBackup, ScreenSettings, ScreenKeys}
	for i, w := range want {
		m, _ = sendRoot(t, m, "tab")
		if m.active != w {
			t.Fatalf("tab #%d: active = %v, want %v", i+1, m.active, w)
		}
	}
}

func TestNav_ShiftTabCyclesBackward(t *testing.T) {
	m := Model{active: ScreenKeys}
	m, _ = sendRoot(t, m, "shift+tab")
	if m.active != ScreenSettings {
		t.Fatalf("shift+tab from Keys: active = %v, want Settings", m.active)
	}
}

// fullModel builds a realistically-constructed root Model via New (the same
// constructor cmd/keyward uses), sized and landed on the Keys screen, so a test
// can drive the whole program instead of an isolated sub-model.
func fullModel(t *testing.T) Model {
	t.Helper()
	dir := t.TempDir()
	sshDir := filepath.Join(dir, ".ssh")
	vaultDir := filepath.Join(dir, ".keyward")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgBytes := []byte("Host x\n    HostName example.com\n    User git\n")
	if err := os.WriteFile(filepath.Join(sshDir, "config"), cfgBytes, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.ParseBytes("config", cfgBytes)
	report := audit.Run(keyFixture(), &cfg, sshDir)

	m := New(keyFixture(), &cfg, report, sshDir, vaultDir)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m = next.(Model)
	m.active = ScreenKeys // simulate an unlocked vault landing on the key list
	return m
}

// TestFullProgram_RendersEveryScreen tabs through the whole program end to end and
// asserts each screen both becomes active in the expected order and renders a
// non-empty view without panicking: the full-program complement to the isolated
// sub-model tests. Colour is not asserted (lipgloss strips it under `go test`).
func TestFullProgram_RendersEveryScreen(t *testing.T) {
	m := fullModel(t)

	for i, want := range tabScreens {
		if i > 0 {
			m, _ = sendRoot(t, m, "tab")
		}
		if m.active != want {
			t.Fatalf("after %d tabs: active = %v, want %v", i, m.active, want)
		}
		if strings.TrimSpace(m.View()) == "" {
			t.Errorf("screen %v rendered an empty view", want)
		}
	}
}

// TestFullProgram_DrillIntoDetailAndBack drives the Keys -> Detail -> Keys action
// path through the root model, verifying the sub-screen navigation and that the
// detail view renders.
func TestFullProgram_DrillIntoDetailAndBack(t *testing.T) {
	m := fullModel(t)

	m, _ = sendRoot(t, m, "enter")
	if m.active != ScreenDetail {
		t.Fatalf("enter on a key should open Detail, active = %v", m.active)
	}
	if strings.TrimSpace(m.View()) == "" {
		t.Error("detail screen rendered an empty view")
	}

	m, _ = sendRoot(t, m, "esc")
	if m.active != ScreenKeys {
		t.Fatalf("esc from Detail should return to Keys, active = %v", m.active)
	}
}

// TestRestore_ReloadsStore guards against silent metadata loss: after a restore
// overwrites metadata.age, the in-memory store must be reloaded from it, otherwise
// the restored entries are invisible and the next Save clobbers the restored file.
func TestRestore_ReloadsStore(t *testing.T) {
	dir := t.TempDir()
	vaultDir := filepath.Join(dir, ".keyward")
	if err := storage.Init(vaultDir); err != nil {
		t.Fatal(err)
	}
	id, err := crypto.InitMasterKey(filepath.Join(vaultDir, "master.key"), "pw")
	if err != nil {
		t.Fatal(err)
	}

	// The on-disk metadata.age (as if just restored) carries an entry.
	restored := storage.Store{Keys: map[string]storage.KeyMetadata{}}
	if err := storage.Put(&restored, storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "restored"}); err != nil {
		t.Fatal(err)
	}
	if err := storage.Save(&restored, vaultDir, id); err != nil {
		t.Fatal(err)
	}

	// The model still holds the stale, empty store it loaded at unlock.
	stale := storage.Store{Keys: map[string]storage.KeyMetadata{}}
	m := Model{
		active:     ScreenBackup,
		identity:   id,
		vaultDir:   vaultDir,
		sshDir:     dir,
		store:      &stale,
		backupView: newBackupModel(dir, vaultDir, id),
	}

	next, _ := m.Update(backupResultMsg{restored: true})
	m = next.(Model)

	if _, err := storage.Get(*m.store, "SHA256:x"); err != nil {
		t.Fatalf("store not reloaded after restore: %v", err)
	}
}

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

// TestKeyList_PublicOnlySeverity ensures the key-list badge reflects a public-only
// key's audit findings (recorded under its public path), instead of showing "OK".
func TestKeyList_PublicOnlySeverity(t *testing.T) {
	pub := "/ssh/legacy.pub"
	k := keys.Key{PublicKeyPath: pub, IsPublicOnly: true, Algorithm: "ssh-dss"}
	results := []audit.AuditResult{{KeyPath: pub, Severity: audit.Critical, Category: audit.CategoryKey, Message: "weak"}}

	m := newKeyListModel([]keys.Key{k}, results, "/ssh")
	if len(m.items) != 1 {
		t.Fatalf("want 1 item, got %d", len(m.items))
	}
	if m.items[0].severity != audit.Critical {
		t.Errorf("public-only key severity = %q, want CRITICAL", m.items[0].severity)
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

// writeKeyPair writes <name>.pub with a valid authorized_keys line and, when
// private is non-nil, <name> with exactly those bytes. Passing junk bytes yields
// the "private file present but unparseable" state that keys.Parse represents
// with an empty PrivateKeyPath and a set UnparsedPrivatePath.
func writeKeyPair(t *testing.T, dir, name string, private []byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".pub"), ssh.MarshalAuthorizedKey(sshPub), 0600); err != nil {
		t.Fatal(err)
	}
	if private != nil {
		if err := os.WriteFile(filepath.Join(dir, name), private, 0600); err != nil {
			t.Fatal(err)
		}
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

// TestUnparseableKey_AuditFindingsReachTheUI guards the coupling between the
// audit and the UI: both resolve a key through IdentityPath, and the list looks
// findings up by that path in a plain map. If the two ever diverge again the
// lookup silently yields no severity, so the badge assertion is the tripwire.
func TestUnparseableKey_AuditFindingsReachTheUI(t *testing.T) {
	dir := t.TempDir()
	writeKeyPair(t, dir, "id_junk", []byte("JUNK\n-----BEGIN OPENSSH PRIVATE KEY-----\n"))

	ks, err := keys.Parse(dir)
	if err != nil {
		t.Fatal(err)
	}
	report := audit.Run(ks, nil, dir)

	var found bool
	for _, r := range report.Results {
		if strings.Contains(r.Message, "not recognized") {
			found = true
			if r.KeyPath != ks[0].UnparsedPrivatePath {
				t.Errorf("finding KeyPath = %q, want the private file %q", r.KeyPath, ks[0].UnparsedPrivatePath)
			}
		}
	}
	if !found {
		t.Fatal("no \"not recognized\" finding")
	}

	list := newKeyListModel(ks, report.Results, dir)
	if list.items[0].severity != audit.Warning {
		t.Errorf("list severity = %q, want WARNING (findings did not reach the UI)", list.items[0].severity)
	}

	detail := newKeyDetailModel(ks[0], report.Results, nil, false)
	if len(detail.findings) == 0 {
		t.Error("detail screen shows no findings")
	}
	detail.width, detail.height = 120, 30
	out := detail.view()
	if !strings.Contains(out, "id_junk") || !strings.Contains(out, "not recognized") {
		t.Error("detail view must name the private file and mark it as not recognized")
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

// A key generated into another directory must not join the list (it vanished at
// the next rescan); a notice, not an error, tells the user where it went, and the
// next key press dismisses it.
func TestGenerate_KeyOutsideSSHDirNotListed(t *testing.T) {
	m := Model{active: ScreenGenerate, sshDir: "/home/u/.ssh", width: 100, height: 30}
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
	if strings.Contains(m.statusBar(), "key saved") {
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

// TestSaveStore_SnapshotsBeforeSave proves the background save marshals a snapshot:
// mutating the live store after saveStore() is called must not change what lands
// on disk, so a concurrent metadata edit cannot race the Save's map read.
func TestSaveStore_SnapshotsBeforeSave(t *testing.T) {
	dir := t.TempDir()
	vaultDir := filepath.Join(dir, ".keyward")
	if err := storage.Init(vaultDir); err != nil {
		t.Fatal(err)
	}
	id, err := crypto.InitMasterKey(filepath.Join(vaultDir, "master.key"), "pw")
	if err != nil {
		t.Fatal(err)
	}

	st := storage.Store{Keys: map[string]storage.KeyMetadata{}}
	if err := storage.Put(&st, storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "snapshot"}); err != nil {
		t.Fatal(err)
	}
	m := Model{store: &st, identity: id, vaultDir: vaultDir}

	cmd := m.saveStore()
	// Mutate the live store after the snapshot is taken but before the save runs.
	delete(st.Keys, "SHA256:x")
	st.Keys["SHA256:y"] = storage.KeyMetadata{Fingerprint: "SHA256:y"}

	runCmd(cmd)

	loaded, err := storage.Load(vaultDir, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Get(loaded, "SHA256:x"); err != nil {
		t.Error("snapshot should have saved the pre-mutation entry SHA256:x")
	}
	if _, err := storage.Get(loaded, "SHA256:y"); err == nil {
		t.Error("post-snapshot mutation SHA256:y must not appear in the saved store")
	}
}

// Background saves run on separate goroutines, so a newer snapshot can reach the
// disk before an older one. The older save must then be dropped instead of
// overwriting the newer metadata.
func TestSaveStore_StaleSnapshotDropped(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), ".keyward")
	if err := storage.Init(vaultDir); err != nil {
		t.Fatal(err)
	}
	id, err := crypto.InitMasterKey(filepath.Join(vaultDir, "master.key"), "pw")
	if err != nil {
		t.Fatal(err)
	}

	st := storage.Store{Keys: map[string]storage.KeyMetadata{}}
	m := Model{store: &st, identity: id, vaultDir: vaultDir, saver: &storeSaver{}}

	st.Keys["SHA256:x"] = storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "old"}
	older := m.saveStore()
	st.Keys["SHA256:x"] = storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "new"}
	newer := m.saveStore()

	runCmd(newer)
	runCmd(older)

	loaded, err := storage.Load(vaultDir, id)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Keys["SHA256:x"].Note; got != "new" {
		t.Fatalf("note on disk = %q, want the newer snapshot %q", got, "new")
	}
}

func TestNav_QQuitsFromKeys(t *testing.T) {
	m := Model{active: ScreenKeys}
	next, cmd := m.Update(k("q"))
	_, cmd = next.Update(runCmd(cmd))
	if _, ok := runCmd(cmd).(tea.QuitMsg); !ok {
		t.Fatalf("q on keys screen should quit; got %T", runCmd(cmd))
	}
}

func TestQuit_AsksAboutUnsavedConfig(t *testing.T) {
	press := func(m Model, key string) (Model, tea.Cmd) {
		next, cmd := m.Update(k(key))
		if msg, ok := runCmd(cmd).(quitMsg); ok {
			next, cmd = next.(Model).Update(msg)
		}
		return next.(Model), cmd
	}
	quits := func(cmd tea.Cmd) bool {
		_, ok := runCmd(cmd).(tea.QuitMsg)
		return ok
	}

	for _, first := range []string{"q", "ctrl+c"} {
		t.Run(first, func(t *testing.T) {
			m := fullModel(t)
			m.cfg.Modified = true
			m, cmd := press(m, first)
			if quits(cmd) || !strings.Contains(m.View(), "unsaved changes") {
				t.Fatalf("%s with unsaved config edits should ask first:\n%s", first, m.View())
			}
			m, cmd = press(m, "j")
			if quits(cmd) || strings.Contains(m.View(), "unsaved changes") {
				t.Fatalf("any other key should cancel the question:\n%s", m.View())
			}
			m, _ = press(m, first)
			if _, cmd = press(m, first); !quits(cmd) {
				t.Fatalf("a second %s should quit", first)
			}
		})
	}

	m := fullModel(t)
	if _, cmd := press(m, "q"); !quits(cmd) {
		t.Fatal("q without unsaved edits should quit at once")
	}
}

func TestRestorePrompt_MentionsUnsavedConfig(t *testing.T) {
	m := fullModel(t)
	m.cfg.Modified = true
	m, _ = m.navigate(navigateMsg{to: ScreenBackup})
	m.backupView.promptStep, m.backupView.restoreTarget = stepConfirm, "b.tar.age"
	if p := m.prompt(); !strings.Contains(p, "Unsaved changes in the config editor") {
		t.Fatalf("restore prompt = %q", p)
	}
}

// §4.8: q while searching types the letter instead of quitting.
func TestNav_QDoesNotQuitWhileSearching(t *testing.T) {
	m := Model{active: ScreenKeys}
	m.keyList = newKeyListModel(nil, nil, "")
	m.keyList.searching = true
	next, cmd := m.Update(k("q"))
	m = next.(Model)
	if _, ok := runCmd(cmd).(tea.QuitMsg); ok {
		t.Fatal("q while searching must not quit")
	}
	if m.keyList.query != "q" {
		t.Fatalf("q while searching should be typed; query = %q", m.keyList.query)
	}
}

// ── §4 key list search ──────────────────────────────────────────────────────

func keyFixture() []keys.Key {
	return []keys.Key{
		{PrivateKeyPath: "/home/u/.ssh/id_ed25519", Algorithm: "ssh-ed25519", BitSize: 256},
		{PrivateKeyPath: "/home/u/.ssh/id_rsa", Algorithm: "ssh-rsa", BitSize: 2048},
	}
}

func TestKeys_SearchFilters(t *testing.T) { // §4.4
	m := newKeyListModel(keyFixture(), nil, "")
	m.searching = true
	m, _ = m.update(k("rsa"))
	vis := m.visible()
	if len(vis) != 1 || !strings.HasSuffix(vis[0].key.PrivateKeyPath, "id_rsa") {
		t.Fatalf("search 'rsa' should leave only id_rsa; got %d items", len(vis))
	}
}

// §4.5: backspace deletes whole runes (UTF-8), never panics on multibyte input.
func TestKeys_SearchBackspaceByRune(t *testing.T) {
	m := newKeyListModel(keyFixture(), nil, "")
	m.searching = true
	m, _ = m.update(k("rs😀"))
	if m.query != "rs😀" {
		t.Fatalf("query after typing = %q", m.query)
	}
	m, _ = m.update(k("backspace"))
	if m.query != "rs" {
		t.Fatalf("after one backspace = %q, want %q", m.query, "rs")
	}
	m, _ = m.update(k("backspace"))
	if m.query != "r" {
		t.Fatalf("after two backspaces = %q, want %q", m.query, "r")
	}
}

func TestKeys_SearchEscClearsEnterKeeps(t *testing.T) { // §4.6
	// Enter exits search but keeps the filter.
	m := newKeyListModel(keyFixture(), nil, "")
	m.searching = true
	m, _ = m.update(k("rsa"))
	m, _ = m.update(k("enter"))
	if m.searching || m.query != "rsa" {
		t.Fatalf("enter should keep filter: searching=%v query=%q", m.searching, m.query)
	}
	// Esc clears the filter entirely.
	m, _ = m.update(k("esc"))
	if m.query != "" {
		t.Fatalf("esc should clear filter; query=%q", m.query)
	}
	if len(m.visible()) != 2 {
		t.Fatalf("after clear, all keys visible; got %d", len(m.visible()))
	}
}

// §4.9: 'i' opens an inline import prompt; typing edits the path, esc cancels.
func TestKeys_ImportModeToggle(t *testing.T) {
	m := newKeyListModel(keyFixture(), nil, "/tmp/ssh")
	m, _ = m.update(k("i"))
	if !m.importing {
		t.Fatal("'i' should enter import mode")
	}
	m, _ = m.update(k("key"))
	if m.importPath != "key" {
		t.Fatalf("import path = %q, want %q", m.importPath, "key")
	}
	m, _ = m.update(k("esc"))
	if m.importing || m.importPath != "" {
		t.Fatalf("esc should cancel import: importing=%v path=%q", m.importing, m.importPath)
	}
}

// Enter with an empty path just closes the prompt without running a command.
func TestKeys_ImportEmptyPathCancels(t *testing.T) {
	m := newKeyListModel(keyFixture(), nil, "/tmp/ssh")
	m, _ = m.update(k("i"))
	m, cmd := m.update(k("enter"))
	if m.importing {
		t.Fatal("enter should exit import mode")
	}
	if cmd != nil {
		t.Fatalf("empty path should not trigger a command; got %T", runCmd(cmd))
	}
}

// Regression: rebuilding the key list after an import must not collapse its
// viewport to a single row (it lost width/height before propagateSize was added).
func TestKeys_ImportKeepsListSize(t *testing.T) {
	m := Model{active: ScreenKeys, width: 100, height: 40, keys: keyFixture()}
	m.keyList = newKeyListModel(m.keys, nil, "")
	m = m.propagateSize()
	baseline := m.keyList.height
	if baseline <= 1 {
		t.Fatalf("baseline list height = %d, want > 1", baseline)
	}

	next, _ := m.Update(keyImportedMsg{key: keys.Key{
		PrivateKeyPath: "/home/u/.ssh/imported", Algorithm: "ssh-ed25519", BitSize: 256,
	}})
	m = next.(Model)

	// The success message takes its rows (plus the blank one above it) from the list.
	if want := baseline - m.messageHeight(); m.keyList.height != want || want <= 1 {
		t.Fatalf("list height after import = %d, want %d", m.keyList.height, want)
	}
	if len(m.keyList.items) != 3 {
		t.Fatalf("imported key not added: %d items", len(m.keyList.items))
	}
}

// Regression: saving the config triggers a re-scan, and handling the result
// rebuilds both the config editor and the key list from scratch. That drops
// their width/height, and the Hosts/Parameters panes clamp their row windows to
// a single line, so right after a save the editor showed one host and one
// param until the user switched tabs (navigate happens to call propagateSize).
func TestConfig_ReloadKeepsPaneSize(t *testing.T) {
	cfg := config.ParseBytes("/home/u/.ssh/config", []byte("Host a\n    User a\n\nHost b\n    User b\n"))
	m := Model{active: ScreenConfig, width: 100, height: 40, cfg: &cfg}
	m.cfgEditor = newConfigModel(m.cfg, "/home/u/.ssh", t.TempDir())
	m.keyList = newKeyListModel(nil, nil, "")
	m = m.propagateSize()

	baseline := m.cfgEditor.height
	if baseline <= 1 {
		t.Fatalf("baseline editor height = %d, want > 1", baseline)
	}

	next, _ := m.Update(keysReloadedMsg{sshDir: "/home/u/.ssh", cfg: &cfg})
	m = next.(Model)

	if m.cfgEditor.height != baseline {
		t.Fatalf("editor height after reload = %d, want %d", m.cfgEditor.height, baseline)
	}
	if m.keyList.height != baseline {
		t.Fatalf("key list height after reload = %d, want %d", m.keyList.height, baseline)
	}
}

// ── §1/§2 setup & unlock validation ─────────────────────────────────────────

func TestSetup_EmptyPassword(t *testing.T) { // §1.2
	m := newSetupModel(t.TempDir(), "master.key")
	m, _ = m.update(k("enter")) // pass -> conf
	m, _ = m.update(k("enter")) // submit
	if m.formErr == nil || !strings.Contains(m.formErr.Error(), "must not be empty") {
		t.Fatalf("expected empty-password error; got %v", m.formErr)
	}
}

func TestSetup_PasswordsMismatch(t *testing.T) { // §1.3
	m := newSetupModel(t.TempDir(), "master.key")
	m, _ = m.update(k("hunter2")) // type into pass (focused 0)
	m, _ = m.update(k("tab"))     // -> conf
	m, _ = m.update(k("nope"))    // type into conf
	m, _ = m.update(k("enter"))   // submit (focused 1)
	if m.formErr == nil || !strings.Contains(m.formErr.Error(), "do not match") {
		t.Fatalf("expected mismatch error; got %v", m.formErr)
	}
	if m.confInput.Value() != "" {
		t.Fatalf("confirm field should be cleared after mismatch; got %q", m.confInput.Value())
	}
}

func TestSetup_FocusNavigation(t *testing.T) { // §1.4
	m := newSetupModel(t.TempDir(), "master.key")
	if m.focused != 0 {
		t.Fatalf("initial focus = %d, want 0", m.focused)
	}
	m, _ = m.update(k("tab"))
	if m.focused != 1 {
		t.Fatalf("after tab focus = %d, want 1", m.focused)
	}
	m, _ = m.update(k("shift+tab"))
	if m.focused != 0 {
		t.Fatalf("after shift+tab focus = %d, want 0", m.focused)
	}
}

func TestUnlock_EmptyPassword(t *testing.T) { // §2.3
	m := newUnlockModel(t.TempDir(), "master.key")
	m, _ = m.update(k("enter"))
	if m.formErr == nil || !strings.Contains(m.formErr.Error(), "must not be empty") {
		t.Fatalf("expected empty-password error; got %v", m.formErr)
	}
}

// ── §7 generate ─────────────────────────────────────────────────────────────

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
	msg, ok := runCmd(cmd).(keyGeneratedMsg)
	if !ok {
		t.Fatalf("expected keyGeneratedMsg; got %T", runCmd(cmd))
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

// ── §8 config editor ────────────────────────────────────────────────────────

func loadConfig(t *testing.T) (*config.Config, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	body := "Host *\n    StrictHostKeyChecking no\n\nHost myserver\n    HostName 10.0.0.1\n    User admin\n"
	if err := fsutil.WriteAtomic(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return &c, dir
}

// Regression: a key with no usable private key has no PrivateKeyPath, and the
// list row, the detail heading and the search index all keyed off that field. The
// row rendered nameless, the detail screen said "Key:" and nothing else, and
// Modified printed the zero time. Reported on Windows 26.07.
func TestKeys_KeysWithoutUsablePrivateKeyAreNamed(t *testing.T) {
	tests := []struct {
		name     string
		key      keys.Key
		wantName string
	}{
		{
			// Identity is the private file: that is the one the user has to fix.
			name: "unparseable private half",
			key: keys.Key{
				UnparsedPrivatePath: "/home/u/.ssh/id_junk",
				PublicKeyPath:       "/home/u/.ssh/id_junk.pub",
				Algorithm:           "ssh-ed25519",
				BitSize:             256,
				Comment:             "junk@keyward",
			},
			wantName: "/home/u/.ssh/id_junk",
		},
		{
			name: "public only",
			key: keys.Key{
				PublicKeyPath: "/home/u/.ssh/id_orphan.pub",
				IsPublicOnly:  true,
				Algorithm:     "ssh-ed25519",
				BitSize:       256,
			},
			wantName: "/home/u/.ssh/id_orphan.pub",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list := newKeyListModel([]keys.Key{tt.key}, nil, "/home/u/.ssh")
			list.width, list.height = 120, 20
			if out := list.view(); !strings.Contains(out, tt.wantName) {
				t.Errorf("list row must be named %q", tt.wantName)
			}

			// Searching by name must find it too, not just by comment or algorithm.
			list.query = filepath.Base(tt.wantName)
			if got := len(list.visible()); got != 1 {
				t.Errorf("search by name matched %d rows, want 1", got)
			}

			detail := newKeyDetailModel(tt.key, nil, nil, false)
			detail.width, detail.height = 120, 30
			out := detail.view()
			// Assert on the heading line alone: the path fields further down also
			// contain the filename, so a whole-output match would pass even when the
			// heading is empty.
			heading := strings.SplitN(out, "\n", 2)[0]
			if !strings.Contains(heading, tt.wantName) {
				t.Errorf("detail heading must name the key; got %q", heading)
			}
			if strings.Contains(out, "0001-01-01") {
				t.Error("zero modification time must not be printed as a date")
			}
		})
	}
}

// Regression: a CRLF config wiped rows off the screen. Comment rows render the
// token's Raw line (so a commented-out param shows exactly as written), and on
// a CRLF file that Raw ends in '\r'. Printing it reset the cursor to column 0
// and overwrote whatever was already on that row, including the host name in
// the neighbouring pane, since the two panes are joined line by line. Reported
// on Windows 26.07: the first host's name vanished and the divider jumped.
func TestConfig_CRLFCommentDoesNotCorruptRender(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	body := "# header comment\r\n\r\nHost insecure\r\n    User root\r\n#    Port 22\r\n\r\nHost fine\r\n    User deploy\r\n"
	if err := fsutil.WriteAtomic(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}

	m := newConfigModel(&cfg, dir, t.TempDir())
	m.width, m.height = 100, 30

	out := m.view()
	if strings.ContainsRune(out, '\r') {
		t.Error("rendered view contains a carriage return; it will corrupt the terminal")
	}
	// The name of the block that owns the header comment must survive.
	if !strings.Contains(out, "insecure") {
		t.Error("host name missing from the rendered view")
	}

	// Same check with the cursor parked on the comment row in the params pane,
	// which takes the other of the two Raw-rendering branches.
	m.paneRight = true
	m.paramCursor = 1
	if out := m.view(); strings.ContainsRune(out, '\r') {
		t.Error("selected comment row emits a carriage return")
	}

	// The file itself must be untouched: Raw is sanitized for display only.
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != body {
		t.Error("rendering must not rewrite the config file")
	}
}

// A successful save reports success through the message area, replacing any
// earlier failure shown there.
func TestConfig_SaveReportsSuccess(t *testing.T) {
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	m, _ = m.update(k("a")) // add a host so the config is modified
	m, _ = m.update(k("staging"))
	m, _ = m.update(k("enter"))
	if !m.cfg.Modified {
		t.Fatal("expected modified config")
	}

	root := Model{active: ScreenConfig, cfg: cfg, sshDir: dir, cfgEditor: m, width: 100, height: 30}
	root, _ = root.setStatus(statusError, "save failed: earlier problem")
	_, cmd := m.update(k("s"))
	root = applyCmd(root, cmd)
	if root.status.level != statusSuccess || root.status.text != "saved" {
		t.Fatalf("status after a successful save = %+v, want success \"saved\"", root.status)
	}
}

func TestConfig_AddHost(t *testing.T) { // §8.4
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	before := len(cfg.Blocks)
	m, _ = m.update(k("a")) // add host
	m, _ = m.update(k("staging"))
	m, _ = m.update(k("enter"))
	if len(m.cfg.Blocks) != before+1 {
		t.Fatalf("blocks = %d, want %d", len(m.cfg.Blocks), before+1)
	}
	if !m.cfg.Modified {
		t.Fatal("config should be marked modified")
	}
	if m.cfg.Blocks[len(m.cfg.Blocks)-1].Pattern != "staging" {
		t.Fatalf("new block pattern = %q", m.cfg.Blocks[len(m.cfg.Blocks)-1].Pattern)
	}
}

// Deleting a block must remove the one under the cursor even when another block
// carries the same pattern; deletion used to look the block up by pattern and
// remove the first match.
func TestConfig_DeleteDuplicatePatternBlock(t *testing.T) {
	cfg := config.ParseBytes("cfg", []byte("Host *\n    User top\n\nHost *\n    User bottom\n"))
	m := newConfigModel(&cfg, t.TempDir(), t.TempDir())
	m, _ = m.update(k("down"))
	m, _ = m.update(k("d"))
	m, _ = m.update(k("d"))
	if len(m.cfg.Blocks) != 1 {
		t.Fatalf("blocks = %d, want 1", len(m.cfg.Blocks))
	}
	if v, _ := config.GetParam(&m.cfg.Blocks[0], "User"); len(v) != 1 || v[0] != "top" {
		t.Fatalf("remaining block User = %v, want [top]", v)
	}
}

func TestConfig_AddParam(t *testing.T) { // §8.6
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	m, _ = m.update(k("enter")) // focus right pane (block 0)
	m, _ = m.update(k("a"))     // add param
	m, _ = m.update(k("Port"))
	m, _ = m.update(k("enter")) // key -> value
	m, _ = m.update(k("2222"))
	m, _ = m.update(k("enter")) // confirm
	if m.addingParam {
		t.Fatal("still in add-param mode after confirm")
	}
	if !m.cfg.Modified {
		t.Fatal("config should be modified after add param")
	}
	found := false
	for _, tok := range m.cfg.Blocks[0].Tokens {
		if tok.Type == config.PARAM && tok.Key == "Port" && tok.Value == "2222" {
			found = true
		}
	}
	if !found {
		t.Fatal("Port 2222 not added to block")
	}
}

// A keyword missing from the dictionary is added as written, with a notice:
// OpenSSH gains keywords faster than the dictionary does.
func TestConfig_AddParamUnknownKeyword(t *testing.T) { // §8.7
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	m, _ = m.update(k("enter"))
	m, _ = m.update(k("a"))
	m, _ = m.update(k("Foobar"))
	m, cmd := m.update(k("enter"))
	if m.addParamErr != "" {
		t.Fatalf("unknown keyword was rejected: %q", m.addParamErr)
	}
	if cmd == nil {
		t.Fatal("expected a notice about the unknown keyword")
	}
	if msg, ok := cmd().(statusMsg); !ok || msg.level != statusNotice || !strings.Contains(msg.text, "Foobar") {
		t.Fatalf("notice = %#v, want a statusNotice naming the keyword", cmd())
	}

	m, _ = m.update(k("baz"))
	m, _ = m.update(k("enter"))
	if vals, ok := config.GetParam(&m.cfg.Blocks[0], "Foobar"); !ok || vals[0] != "baz" {
		t.Fatalf("Foobar baz not added; got %v", vals)
	}
}

// Host and Match open blocks; added as a parameter they would split the block
// they were added to once the file is written and read back.
func TestConfig_AddParamRejectsBlockKeywords(t *testing.T) {
	for _, key := range []string{"Host", "match"} {
		cfg, dir := loadConfig(t)
		m := newConfigModel(cfg, dir, t.TempDir())
		m, _ = m.update(k("enter")) // open the first block's parameters
		m, _ = m.update(k("a"))
		m, _ = m.update(k(key))
		m, _ = m.update(k("enter"))
		if m.addParamErr == "" {
			t.Errorf("%s accepted as a parameter key", key)
		}
	}
}

func TestConfig_PortValidation(t *testing.T) { // §8.8
	for _, tc := range []struct{ val, want string }{
		{"abc", "must be a number"},
		{"99999", "between 1 and 65535"},
	} {
		if err := config.ValidateParamValue("Port", tc.val); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("Port=%q: got %v, want substring %q", tc.val, err, tc.want)
		}
	}
	if err := config.ValidateParamValue("Port", "2222"); err != nil {
		t.Fatalf("Port=2222 should be valid; got %v", err)
	}
}

// §8.9: ForwardAgent takes yes, no, a socket path or a $VARIABLE; AddKeysToAgent
// takes yes, no, ask, confirm or a lifetime.
func TestConfig_ForwardAgentAccepts(t *testing.T) {
	for _, v := range []string{"yes", "no", "$SSH_AUTH_SOCK", "~/.ssh/agent.sock"} {
		if err := config.ValidateParamValue("ForwardAgent", v); err != nil {
			t.Fatalf("ForwardAgent=%q should be valid; got %v", v, err)
		}
	}
	for _, v := range []string{"yes", "ask", "confirm", "1h", "confirm 30m"} {
		if err := config.ValidateParamValue("AddKeysToAgent", v); err != nil {
			t.Fatalf("AddKeysToAgent=%q should be valid; got %v", v, err)
		}
	}
	if err := config.ValidateParamValue("AddKeysToAgent", "maybe"); err == nil {
		t.Fatal("AddKeysToAgent=maybe should be rejected")
	}
	if err := config.ValidateParamValue("ForwardAgent", "maybe"); err == nil {
		t.Fatal("ForwardAgent=maybe should be rejected")
	}
}

func TestConfig_ToggleComment(t *testing.T) { // §8.11
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	m, _ = m.update(k("enter")) // right pane, block 0 (Host *) has 1 param
	m, _ = m.update(k("t"))     // toggle comment
	if !m.cfg.Modified {
		t.Fatal("toggle should mark config modified")
	}
	blk := m.cfg.Blocks[0]
	if blk.Tokens[paramTokenIdx(&blk, 0)].Type != config.COMMENT {
		t.Fatal("param should be commented out after toggle")
	}
	m, _ = m.update(k("t")) // toggle back
	blk = m.cfg.Blocks[0]
	if blk.Tokens[paramTokenIdx(&blk, 0)].Type != config.PARAM {
		t.Fatal("param should be uncommented after second toggle")
	}
}

func TestConfig_CreateEmptyWhenMissing(t *testing.T) { // §8.16
	dir := t.TempDir()
	m := newConfigModel(nil, dir, t.TempDir())
	m, _ = m.update(k("n"))
	if m.cfg == nil {
		t.Fatal("'n' should create an empty config")
	}
	if _, err := config.ParseFile(filepath.Join(dir, "config")); err != nil {
		t.Fatalf("config file not created: %v", err)
	}
}

// A config created with 'n' must survive switching tabs: the editor is rebuilt
// from the root model's cfg on every visit, and the root used to keep nil.
func TestConfig_CreatedConfigSurvivesTabSwitch(t *testing.T) {
	dir := t.TempDir()
	m := Model{active: ScreenConfig, sshDir: dir, width: 100, height: 30}
	m, _ = m.navigate(navigateMsg{to: ScreenConfig})

	next, cmd := m.Update(k("n"))
	m = applyCmd(next.(Model), cmd)

	m.cfgEditor, _ = m.cfgEditor.update(k("a"))
	m.cfgEditor, _ = m.cfgEditor.update(k("staging"))
	m.cfgEditor, _ = m.cfgEditor.update(k("enter"))

	m, _ = m.navigate(navigateMsg{to: ScreenKeys})
	m, _ = m.navigate(navigateMsg{to: ScreenConfig})

	if m.cfgEditor.cfg == nil {
		t.Fatal("editor lost the created config after a tab switch")
	}
	if len(m.cfgEditor.cfg.Blocks) != 1 || m.cfgEditor.cfg.Blocks[0].Pattern != "staging" {
		t.Fatalf("unsaved block lost after a tab switch: %+v", m.cfgEditor.cfg.Blocks)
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

// A key comment and a file name are free text off disk. Rendered raw, an ESC
// sequence in them would drive the terminal (OSC 52 rewrites the clipboard), so
// the key list and the detail screen must strip control characters.
func TestKeys_StripControlCharsFromDiskStrings(t *testing.T) {
	hostile := "evil\x1b]52;c;cm0gLXJmIH4=\x07\u009b2J"
	key := keys.Key{
		PrivateKeyPath: "/ssh/id_" + hostile, PublicKeyPath: "/ssh/id_" + hostile + ".pub",
		Algorithm: "ssh-ed25519", Fingerprint: "SHA256:x", Comment: hostile,
	}
	results := []audit.AuditResult{{
		KeyPath: key.IdentityPath(), Severity: audit.Critical, Category: audit.CategoryKey,
		Message: "Permissions must be 0600", Fix: "chmod 600 " + key.PrivateKeyPath,
	}}

	list := newKeyListModel([]keys.Key{key}, results, "/ssh")
	list.width, list.height = 160, 20
	detail := newKeyDetailModel(key, results, nil, false)
	detail.width, detail.height = 160, 40

	for name, out := range map[string]string{"list": list.view(), "detail": detail.view()} {
		for _, b := range []byte{0x1b, 0x07, 0x9b} {
			if strings.IndexByte(out, b) >= 0 {
				t.Errorf("%s view contains control byte %#x:\n%q", name, b, out)
			}
		}
	}
	if !strings.Contains(detail.view(), "evil]52;c;cm0gLXJmIH4=2J") {
		t.Error("the printable part of the comment should still be shown")
	}
}

// Saving the config triggers a rescan. That rescan used to rebuild the editor,
// so the "saved" message vanished at once and the cursor jumped to the first
// host; the editor must keep both.
func TestConfig_SaveKeepsStatusAndCursor(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(sshDir, "config")
	if err := os.WriteFile(path, []byte("Host a\n    User x\n\nHost b\n    User y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	vaultDir := filepath.Join(home, ".keyward")
	m := Model{active: ScreenConfig, sshDir: sshDir, vaultDir: vaultDir, cfg: &c, width: 100, height: 30}
	m, _ = m.navigate(navigateMsg{to: ScreenConfig})

	m.cfgEditor, _ = m.cfgEditor.update(k("down")) // select host b
	m.cfgEditor, _ = m.cfgEditor.update(k("r"))
	m.cfgEditor.renameInput.SetValue("b2")
	m.cfgEditor, _ = m.cfgEditor.update(k("enter"))

	next, cmd := m.Update(k("s"))
	m = applyCmd(next.(Model), cmd) // the "saved" message and the rescan

	if m.status.text != "saved" {
		t.Errorf("message after the rescan = %q, want the saved message", m.status.text)
	}
	if m.cfgEditor.blockCursor != 1 {
		t.Errorf("blockCursor after the rescan = %d, want 1 (host b2)", m.cfgEditor.blockCursor)
	}
	if got := m.cfgEditor.cfg.Blocks[1].Pattern; got != "b2" {
		t.Errorf("editor shows %q, want the reloaded b2", got)
	}
	if history, _ := filepath.Glob(filepath.Join(vaultDir, "backups", "config", "config_*.bak")); len(history) != 1 {
		t.Errorf("history copies in the vault = %v, want one", history)
	}
}

func TestScrollOffset(t *testing.T) {
	tests := []struct {
		name                        string
		offset, cursor, rows, total int
		want                        int
	}{
		{"fits on screen", 0, 3, 10, 5, 0},
		{"inside the window", 4, 8, 10, 30, 4},
		{"past the bottom edge", 4, 14, 10, 30, 5},
		{"above the top edge", 6, 3, 10, 30, 3},
		{"list shrank under the window", 20, 4, 10, 12, 2},
		{"zero rows treated as one", 0, 7, 0, 30, 7},
	}
	for _, tt := range tests {
		if got := scrollOffset(tt.offset, tt.cursor, tt.rows, tt.total); got != tt.want {
			t.Errorf("%s: scrollOffset(%d, %d, %d, %d) = %d, want %d",
				tt.name, tt.offset, tt.cursor, tt.rows, tt.total, got, tt.want)
		}
	}
}

// A long list must scroll only when the cursor reaches an edge of the window.
// The window used to be recomputed from the cursor on every frame, so once the
// cursor went below the screen it stayed pinned to the bottom row and moving up
// scrolled the list instead of moving the cursor.
func TestKeys_ScrollMovesOnlyAtEdges(t *testing.T) {
	var ks []keys.Key
	for i := range 30 {
		ks = append(ks, keys.Key{PublicKeyPath: fmt.Sprintf("/ssh/k%02d.pub", i), IsPublicOnly: true})
	}
	m := Model{active: ScreenKeys, keys: ks, sshDir: "/ssh", width: 120, height: 22}
	m.keyList = newKeyListModel(ks, nil, "/ssh")
	m = m.propagateSize()
	rows := m.keyList.listRows()

	press := func(key string, n int) {
		for range n {
			next, _ := m.Update(k(key))
			m = next.(Model)
		}
	}
	firstRow := func() string {
		for _, line := range strings.Split(m.keyList.view(), "\n") {
			if i := strings.Index(line, "/ssh/k"); i >= 0 {
				return line[i : i+len("/ssh/k00")]
			}
		}
		return ""
	}

	press("down", rows+5) // cursor below the first screen: the window follows
	wantTop := fmt.Sprintf("/ssh/k%02d", rows+5-rows+1)
	if got := firstRow(); got != wantTop {
		t.Fatalf("after scrolling down the first row = %s, want %s", got, wantTop)
	}

	press("up", rows-1) // back up to the top edge: the cursor moves, the list stays
	if got := firstRow(); got != wantTop {
		t.Errorf("moving up inside the window scrolled it: first row %s, want %s", got, wantTop)
	}

	press("up", 1) // one more crosses the top edge: now it scrolls by one
	if got, want := firstRow(), fmt.Sprintf("/ssh/k%02d", rows+5-rows); got != want {
		t.Errorf("crossing the top edge: first row %s, want %s", got, want)
	}
}

// An error stays until the user leaves the tab: key presses on the same screen
// keep it, so it can be read; a timed message goes when its timer fires.
func TestStatus_ErrorStaysUntilTabChange(t *testing.T) {
	m := Model{active: ScreenKeys, keys: keyFixture(), width: 100, height: 30}
	m.keyList = newKeyListModel(m.keys, nil, "")
	m = m.propagateSize()

	next, _ := m.Update(errMsg{errors.New("rotation failed")})
	m = next.(Model)
	for _, key := range []string{"down", "up", "j"} {
		next, _ = m.Update(k(key))
		m = next.(Model)
	}
	if m.status.text != "rotation failed" {
		t.Fatalf("error gone after key presses on the same tab: %+v", m.status)
	}
	next, _ = m.Update(clearStatusMsg{token: m.statusToken})
	if next.(Model).status.text == "" {
		t.Fatal("an error must not fade on a timer")
	}
	m, _ = m.navigate(navigateMsg{to: ScreenAudit})
	if m.status.text != "" {
		t.Fatalf("error survived the tab change: %+v", m.status)
	}

	m, _ = m.setStatus(statusSuccess, "saved")
	m, _ = m.navigate(navigateMsg{to: ScreenKeys})
	if m.status.text != "saved" {
		t.Fatal("a timed message runs out on its own; a tab change must not cut it short")
	}
	next, _ = m.Update(clearStatusMsg{token: m.statusToken - 1})
	if next.(Model).status.text == "" {
		t.Fatal("a stale timer tick cleared a newer message")
	}
	next, _ = m.Update(clearStatusMsg{token: m.statusToken})
	if next.(Model).status.text != "" {
		t.Fatal("the success message should go when its timer fires")
	}
}

// The message area sits above the hints with a blank row before it, takes its
// height from the body (the frame keeps its size), and wraps a long message to
// at most maxStatusLines with an ellipsis.
func TestStatus_MessageAreaLayout(t *testing.T) {
	m := Model{active: ScreenKeys, keys: keyFixture(), width: 80, height: 30}
	m.keyList = newKeyListModel(m.keys, nil, "")
	m = m.propagateSize()
	before := lipgloss.Height(m.View())
	bodyBefore := m.keyList.height

	m, _ = m.setStatus(statusError, strings.Repeat("very long failure text ", 30))
	view := m.View()
	if got := lipgloss.Height(view); got != before {
		t.Fatalf("frame height changed from %d to %d with a message", before, got)
	}
	lines := m.messageLines()
	if len(lines) != maxStatusLines || !strings.HasSuffix(lines[len(lines)-1], "…") {
		t.Fatalf("long message not capped at %d lines with an ellipsis: %q", maxStatusLines, lines)
	}
	if got, want := m.keyList.height, bodyBefore-maxStatusLines-1; got != want {
		t.Errorf("body height with a %d-line message = %d, want %d", maxStatusLines, got, want)
	}
	rows := strings.Split(view, "\n")
	for i, r := range rows {
		if strings.Contains(r, "✗  very long") {
			if strings.Trim(rows[i-1], "│ ") != "" {
				t.Errorf("no blank row above the message: %q", rows[i-1])
			}
			if !strings.Contains(rows[i+maxStatusLines+1], "navigate") {
				t.Errorf("hints are not right below the message: %q", rows[i+maxStatusLines+1])
			}
			return
		}
	}
	t.Fatal("message not found in the view")
}

// Confirmations live in the message area too, not in the screen body. The
// question carries no key list: the hints right below show the answer keys.
func TestStatus_ConfirmationInMessageArea(t *testing.T) {
	cfg, dir := loadConfig(t)
	m := Model{active: ScreenConfig, cfg: cfg, sshDir: dir, width: 100, height: 30}
	m, _ = m.navigate(navigateMsg{to: ScreenConfig})
	next, _ := m.Update(k("d"))
	m = next.(Model)

	if area := strings.Join(m.messageLines(), "\n"); !strings.Contains(area, "⚠  delete host *?") || strings.Contains(area, "press") {
		t.Fatalf("delete prompt in the message area = %q, want just the question", area)
	}
	if hints := m.statusBar(); !strings.Contains(hints, "d  confirm delete host") {
		t.Errorf("hints do not show the answer keys: %q", hints)
	}
	if strings.Contains(m.cfgEditor.view(), "delete host?") {
		t.Error("delete prompt still rendered inside the config screen")
	}
	next, _ = m.Update(k("esc"))
	if next.(Model).messageLines() != nil {
		t.Error("cancelling the delete should clear the prompt")
	}
}

// A joined error (errors.Join puts each part on its own line) reads as one
// sentence, and both the message and the hints keep a column off the frame.
func TestStatus_JoinedErrorAndGutter(t *testing.T) {
	m := Model{active: ScreenKeys, width: 100, height: 30}
	next, _ := m.Update(errMsg{errors.Join(errors.New("key rotation failed"), errors.New("failed to create key file"))})
	m = next.(Model)
	if want := "key rotation failed: failed to create key file"; m.status.text != want {
		t.Errorf("status text = %q, want %q", m.status.text, want)
	}
	if lines := m.messageLines(); len(lines) != 1 || !strings.HasPrefix(lines[0], " ✗  ") {
		t.Errorf("message area = %q, want one line starting with a gutter column", lines)
	}
	if hints := strings.Split(m.statusBar(), "\n")[1]; !strings.HasPrefix(hints, " ") {
		t.Errorf("hints touch the frame: %q", hints)
	}
}

// A later success of the same kind of action replaces the error it left.
func TestStatus_SuccessReplacesError(t *testing.T) {
	m := Model{active: ScreenDetail, width: 100, height: 30}
	next, _ := m.Update(errMsg{errors.New("could not add key to agent")})
	m = next.(Model)
	next, _ = m.Update(agentAddedMsg{})
	m = next.(Model)
	if m.status.level != statusSuccess || m.status.text != "added to ssh-agent" {
		t.Fatalf("status after a successful retry = %+v", m.status)
	}
}

// ── §9 backup restore bounds ────────────────────────────────────────────────

// Restore acts on the backup under the cursor; the list shows no numbers and
// marks the selected row with the accent bar like every other list.
func TestBackup_RestoreUsesCursor(t *testing.T) {
	vaultDir := t.TempDir()
	backupsDir := filepath.Join(vaultDir, "backups")
	if err := writeDummyBackups(backupsDir, "a.tar.age", "b.tar.age"); err != nil {
		t.Fatal(err)
	}
	m := newBackupModel(t.TempDir(), vaultDir, nil)
	m.width, m.height = 80, 20
	m, _ = m.update(k("down"))

	view := m.view()
	if strings.Contains(view, "1.") || strings.Contains(view, "2.") {
		t.Errorf("backup list should not be numbered:\n%s", view)
	}
	selected := filepath.Base(m.backups[1])
	for _, line := range strings.Split(view, "\n") {
		if strings.Contains(line, selected) && !strings.HasPrefix(line, "▎") {
			t.Errorf("selected backup row lacks the accent bar: %q", line)
		}
	}

	m, cmd := m.update(k("r"))
	if cmd != nil || m.promptStep != stepConfirm || m.restoreTarget != m.backups[1] {
		t.Fatalf("r should ask to confirm the selected backup; step=%v target=%q", m.promptStep, m.restoreTarget)
	}
}

// Restore must not touch ~/.ssh without an explicit confirmation: r lands on
// stepConfirm; only "y" proceeds, anything else cancels.
func TestBackup_RestoreRequiresConfirmation(t *testing.T) {
	vaultDir := t.TempDir()
	backupsDir := filepath.Join(vaultDir, "backups")
	if err := writeDummyBackups(backupsDir, "a.tar.age", "b.tar.age"); err != nil {
		t.Fatal(err)
	}
	m := newBackupModel(t.TempDir(), vaultDir, nil)
	m, cmd := m.update(k("r"))

	// r must NOT restore straight away: it asks to confirm.
	if m.promptStep != stepConfirm {
		t.Fatalf("expected stepConfirm after selection; got %v", m.promptStep)
	}
	if cmd != nil {
		t.Fatalf("no command should run before confirmation; got %#v", runCmd(cmd))
	}
	if m.restoreTarget == "" {
		t.Fatal("restoreTarget should hold the chosen backup path")
	}

	// A non-y key cancels back to the menu without restoring.
	cancelled, cmd := m.update(k("n"))
	if cancelled.promptStep != stepIdle {
		t.Fatalf("n should cancel to stepIdle; got %v", cancelled.promptStep)
	}
	if cmd != nil {
		t.Fatalf("cancel must not run a command; got %#v", runCmd(cmd))
	}

	// "y" without an unlocked identity reports the locked vault instead of
	// restoring; the screen is only reachable after unlock.
	_, cmd = m.update(k("y"))
	if msg, ok := runCmd(cmd).(statusMsg); !ok || msg.level != statusError {
		t.Fatalf("y with a locked vault should only report an error; got %#v", runCmd(cmd))
	}
}

// ── §10 settings ────────────────────────────────────────────────────────────

func enterChangePass(m settingsModel) settingsModel {
	m, _ = m.updateMenu(k("enter")) // cursor 0 -> change password
	return m
}

func TestSettings_ChangePassMismatch(t *testing.T) { // §10.4
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m = enterChangePass(m)
	m, _ = m.update(k("old"))
	m, _ = m.update(k("enter")) // -> new
	m, _ = m.update(k("aaa"))
	m, _ = m.update(k("enter")) // -> conf
	m, _ = m.update(k("bbb"))
	m, _ = m.update(k("enter")) // submit
	if m.formErr == nil || !strings.Contains(m.formErr.Error(), "do not match") {
		t.Fatalf("expected mismatch; got %v", m.formErr)
	}
}

func TestSettings_ChangePassEmptyFields(t *testing.T) { // §10.5
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m = enterChangePass(m)
	got, _ := m.submitChangePass()
	if got.formErr == nil || !strings.Contains(got.formErr.Error(), "current password") {
		t.Fatalf("expected current-password error; got %v", got.formErr)
	}

	m2 := enterChangePass(newSettingsModel("master.key", "/ssh", "/vault"))
	m2, _ = m2.update(k("old")) // fill old only
	got2, _ := m2.submitChangePass()
	if got2.formErr == nil || !strings.Contains(got2.formErr.Error(), "new password") {
		t.Fatalf("expected new-password error; got %v", got2.formErr)
	}
}

func TestSettings_SSHDirEmpty(t *testing.T) { // §10.10
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m, _ = m.updateMenu(k("down"))  // cursor -> SSH directory
	m, _ = m.updateMenu(k("enter")) // open editor
	m.sshDirInput.SetValue("")
	m, _ = m.update(k("enter"))
	if m.formErr == nil || !strings.Contains(m.formErr.Error(), "must not be empty") {
		t.Fatalf("expected empty-dir error; got %v", m.formErr)
	}
}

func TestSettings_SSHDirChangeEmitsMsg(t *testing.T) { // §10.9
	dir := t.TempDir() // must be a real, existing directory to pass validation
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m, _ = m.updateMenu(k("down"))
	m, _ = m.updateMenu(k("enter"))
	m.sshDirInput.SetValue(dir)
	_, cmd := m.update(k("enter"))
	msg, ok := runCmd(cmd).(settingsSSHDirChangedMsg)
	if !ok || msg.sshDir != dir {
		t.Fatalf("expected SSH-dir-changed msg; got %#v", runCmd(cmd))
	}
}

// The TUI has no shell to expand ~, and the SSH dir is persisted and read back
// at the next start from another working directory, so both "~/x" and a
// relative "x" must be turned into an absolute path before they are used.
func TestSettings_SSHDirExpandsTildeAndRelative(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	want := filepath.Join(home, "ssh2")
	if err := os.Mkdir(want, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(home)

	for _, input := range []string{"~/ssh2", "ssh2"} {
		m := newSettingsModel("master.key", "/ssh", "/vault")
		m, _ = m.updateMenu(k("down"))
		m, _ = m.updateMenu(k("enter"))
		m.sshDirInput.SetValue(input)
		m, cmd := m.update(k("enter"))
		if m.formErr != nil {
			t.Fatalf("%q rejected: %v", input, m.formErr)
		}
		msg, ok := runCmd(cmd).(settingsSSHDirChangedMsg)
		if !ok || msg.sshDir != want {
			t.Errorf("%q saved as %#v, want %q", input, runCmd(cmd), want)
		}
	}
}

// The SSH directory is edited inline in the menu (no separate screen): enter
// starts editing and marks the model busy so global tab/q are suppressed; esc
// cancels back to the menu without navigating away.
func TestSettings_SSHDirInlineEditCancel(t *testing.T) {
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m, _ = m.updateMenu(k("down"))  // cursor -> SSH directory
	m, _ = m.updateMenu(k("enter")) // start inline edit
	if !m.editingSSHDir {
		t.Fatal("enter on SSH directory should start inline edit")
	}
	if m.step != settingsMenu {
		t.Fatalf("inline edit must stay on the menu step; got %v", m.step)
	}
	if !m.isBusy() {
		t.Fatal("inline edit should mark settings busy so tab/q are suppressed")
	}
	m, cmd := m.update(k("esc"))
	if m.editingSSHDir || m.isBusy() {
		t.Fatal("esc should cancel inline edit and clear busy")
	}
	if cmd != nil {
		if _, ok := runCmd(cmd).(navigateMsg); ok {
			t.Fatal("esc that only cancels inline edit must not navigate away")
		}
	}
}

// A nonexistent path must be rejected in the form and must NOT emit a
// dir-changed message; otherwise the key list would be blanked and a bad
// path persisted to prefs.
func TestSettings_SSHDirNonexistentRejected(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope")
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m, _ = m.updateMenu(k("down"))
	m, _ = m.updateMenu(k("enter"))
	m.sshDirInput.SetValue(missing)
	m2, cmd := m.update(k("enter"))
	if m2.formErr == nil {
		t.Fatal("expected form error for nonexistent SSH dir")
	}
	if msg := runCmd(cmd); msg != nil {
		t.Fatalf("nonexistent dir must not emit a message; got %#v", msg)
	}
}

// A path that exists but is a file (not a directory) must also be rejected.
func TestSettings_SSHDirNotADirectoryRejected(t *testing.T) {
	file := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	m := newSettingsModel("master.key", "/ssh", "/vault")
	m, _ = m.updateMenu(k("down"))
	m, _ = m.updateMenu(k("enter"))
	m.sshDirInput.SetValue(file)
	m2, cmd := m.update(k("enter"))
	if m2.formErr == nil || !strings.Contains(m2.formErr.Error(), "not a directory") {
		t.Fatalf("expected not-a-directory error; got %v", m2.formErr)
	}
	if msg := runCmd(cmd); msg != nil {
		t.Fatalf("file path must not emit a message; got %#v", msg)
	}
}

// When a reload scan fails, the model must keep the existing keys and surface
// the error rather than blanking the list.
func TestModel_KeysReloadedErrorKeepsList(t *testing.T) {
	existing := []keys.Key{{PrivateKeyPath: "/ssh/id_ed25519", Algorithm: "ssh-ed25519"}}
	m := Model{active: ScreenKeys, keys: existing, sshDir: "/ssh"}

	next, _ := m.Update(keysReloadedMsg{sshDir: "/bad", err: os.ErrNotExist})
	m = next.(Model)

	if len(m.keys) != 1 || m.keys[0].PrivateKeyPath != "/ssh/id_ed25519" {
		t.Fatalf("keys were altered on reload error: %#v", m.keys)
	}
	if m.status.level != statusError || m.status.text == "" {
		t.Fatalf("expected an error message on reload error; got %+v", m.status)
	}
	if m.sshDir != "/ssh" {
		t.Fatalf("sshDir must not change on reload error; got %q", m.sshDir)
	}
}

// ── §5 key detail metadata edit ─────────────────────────────────────────────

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

// fitRight keeps the head of a string and appends "…" only when it overflows.
func TestFitRight(t *testing.T) {
	cases := []struct {
		name string
		s    string
		n    int
		want string
	}{
		{"fits exactly", "82.70.50.109", 12, "82.70.50.109"},
		{"shorter than n", "60", 12, "60"},
		{"truncated", "/Users/weiqur/.ssh/some-really-long-identity-file", 12, "/Users/weiq…"},
		{"n too small returns input", "value", 1, "value"},
		{"empty", "", 12, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := fitRight(tc.s, tc.n)
			if got != tc.want {
				t.Fatalf("fitRight(%q, %d) = %q, want %q", tc.s, tc.n, got, tc.want)
			}
			if tc.n > 1 && len([]rune(got)) > tc.n {
				t.Fatalf("result %q exceeds width %d", got, tc.n)
			}
		})
	}
}

// Editing an overlong value must scroll horizontally inside a fixed window;
// no rendered line may ever exceed the pane width and push the frame out.
func TestConfig_LongValueNeverOverflows(t *testing.T) {
	cfg, dir := loadConfig(t)
	m := newConfigModel(cfg, dir, t.TempDir())
	m.width, m.height = 100, 20

	long := strings.Repeat("very-long-proxy-command-", 8) // ~192 chars
	m.cfg.Blocks[1].Tokens[2].Value = long                // myserver → HostName

	// Static view: the value is truncated with a trailing ellipsis.
	m, _ = m.update(k("down")) // select "myserver"
	m, _ = m.update(k("enter"))
	for _, line := range strings.Split(m.view(), "\n") {
		if w := lipgloss.Width(line); w > m.width {
			t.Fatalf("static view line overflows: width %d > %d\n%q", w, m.width, line)
		}
	}
	if !strings.Contains(m.view(), "…") {
		t.Fatal("static view should truncate the long value with an ellipsis")
	}

	// Edit mode: the input window is fixed; typing and cursor movement scroll
	// the value instead of widening the row.
	m, _ = m.update(k("e"))
	if !m.editing {
		t.Fatal("expected edit mode")
	}
	if m.editInput.Width <= 0 {
		t.Fatal("editInput.Width must be set on edit start for horizontal scrolling")
	}
	m, _ = m.update(k("x")) // type at the end
	for _, line := range strings.Split(m.view(), "\n") {
		if w := lipgloss.Width(line); w > m.width {
			t.Fatalf("edit view line overflows: width %d > %d\n%q", w, m.width, line)
		}
	}
	m, _ = m.update(k("esc"))

	// Add-param form: a long value typed into the inputs scrolls too.
	m, _ = m.update(k("a"))
	m, _ = m.update(k("ProxyCommand"))
	m, _ = m.update(k("tab"))
	m, _ = m.update(k(long))
	if m.addParamInputs[1].Width <= 0 {
		t.Fatal("add-param input width must be set for horizontal scrolling")
	}
	for _, line := range strings.Split(m.view(), "\n") {
		if w := lipgloss.Width(line); w > m.width {
			t.Fatalf("add-param view line overflows: width %d > %d\n%q", w, m.width, line)
		}
	}
	m, _ = m.update(k("esc"))

	// Hosts pane: renaming to / adding an overlong pattern scrolls inside the
	// pane and never pushes the divider; a long static name is truncated.
	m, _ = m.update(k("esc")) // back to left pane
	m, _ = m.update(k("r"))
	if m.renameInput.Width <= 0 {
		t.Fatal("rename input width must be set for horizontal scrolling")
	}
	m, _ = m.update(k(long))
	hostsPaneOverflow(t, m)
	m, _ = m.update(k("enter")) // commit rename → long static name
	hostsPaneOverflow(t, m)

	m, _ = m.update(k("a"))
	m, _ = m.update(k(long))
	hostsPaneOverflow(t, m)
}

// hostsPaneOverflow asserts no view line spills past the Hosts pane into the
// divider column.
func hostsPaneOverflow(t *testing.T, m configModel) {
	t.Helper()
	leftW, _ := m.paneWidths()
	for _, line := range strings.Split(m.view(), "\n") {
		if w := lipgloss.Width(line); w > m.width {
			t.Fatalf("view line overflows frame: width %d > %d\n%q", w, m.width, line)
		}
		// Every joined line must still carry the divider at column leftW+1.
		plain := []rune(stripANSI(line))
		if strings.ContainsRune(string(plain), '│') && len(plain) > leftW &&
			!strings.HasPrefix(strings.TrimLeft(string(plain[leftW:]), " "), "│") {
			t.Fatalf("divider shifted from column %d:\n%q", leftW+1, string(plain))
		}
	}
}

var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

// stripANSI removes SGR escape sequences so columns can be counted.
func stripANSI(s string) string { return ansiRE.ReplaceAllString(s, "") }

// ── §11 known_hosts viewer ──────────────────────────────────────────────────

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

// khEntries builds n in-memory known_hosts entries for view/nav tests.
func khEntries(n int) []knownhosts.Entry {
	out := make([]knownhosts.Entry, n)
	for i := range out {
		out[i] = knownhosts.Entry{
			Hosts:       []string{fmt.Sprintf("host%d.example", i+1)},
			KeyType:     "ssh-ed25519",
			Fingerprint: "SHA256:abc",
			LineNum:     i + 1,
		}
	}
	return out
}

func TestKnownHosts_NavigatePopulatesFromFile(t *testing.T) {
	sshDir := writeKnownHostsFile(t, 3)
	m := Model{active: ScreenKeys, sshDir: sshDir}
	m, _ = sendRoot(t, m, "tab") // Audit
	m, _ = sendRoot(t, m, "tab") // Config
	m, _ = sendRoot(t, m, "tab") // Generate
	m, _ = sendRoot(t, m, "tab") // Known Hosts
	if m.active != ScreenKnownHosts {
		t.Fatalf("active = %v, want ScreenKnownHosts", m.active)
	}
	if len(m.knownHosts.entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(m.knownHosts.entries))
	}
}

func TestKnownHosts_ForgetTwoStepConfirm(t *testing.T) {
	m := knownHostsModel{entries: khEntries(3), path: "irrelevant"}

	// First d arms the confirmation and issues no command.
	m, cmd := m.update(k("d"))
	if !m.confirmForget {
		t.Fatal("first d should arm confirmForget")
	}
	if cmd != nil {
		t.Fatal("first d should not issue a command")
	}

	// esc cancels the confirmation without navigating away.
	m, cmd = m.update(k("esc"))
	if m.confirmForget {
		t.Fatal("esc should clear confirmForget")
	}
	if cmd != nil {
		t.Fatal("esc that only cancels confirm should not navigate")
	}

	// d, d issues the forget command.
	m, _ = m.update(k("d"))
	m, cmd = m.update(k("d"))
	if m.confirmForget {
		t.Fatal("second d should clear confirmForget")
	}
	if cmd == nil {
		t.Fatal("second d should issue the forget command")
	}
}

func TestKnownHosts_ForgetRemovesEntryAndKeepsSize(t *testing.T) {
	sshDir := writeKnownHostsFile(t, 3)
	m := Model{active: ScreenKeys, sshDir: sshDir, width: 100, height: 30}
	m = m.propagateSize()
	m, _ = sendRoot(t, m, "tab")
	m, _ = sendRoot(t, m, "tab")
	m, _ = sendRoot(t, m, "tab")
	m, _ = sendRoot(t, m, "tab")
	if m.active != ScreenKnownHosts {
		t.Fatalf("active = %v, want ScreenKnownHosts", m.active)
	}
	m.knownHosts.cursor = 1 // target host2.example
	wantH := m.knownHosts.height

	// d, d → forget command, then apply its message through the root model.
	var cmd tea.Cmd
	m.knownHosts, _ = m.knownHosts.update(k("d"))
	m.knownHosts, cmd = m.knownHosts.update(k("d"))
	msg := runCmd(cmd)
	if _, ok := msg.(khForgotMsg); !ok {
		t.Fatalf("expected khForgotMsg, got %T", msg)
	}
	next, _ := m.Update(msg)
	m = next.(Model)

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
	sshDir := writeKnownHostsFile(t, 3)
	path := filepath.Join(sshDir, "known_hosts")
	m := Model{active: ScreenKnownHosts, sshDir: sshDir, width: 100, height: 30}
	m, _ = m.navigate(navigateMsg{to: ScreenKnownHosts})
	m.knownHosts.cursor = 2 // host3.example on line 3

	// Another tool drops the first line; host3 moves up to line 2.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := strings.SplitN(string(data), "\n", 2)[1]
	if err := os.WriteFile(path, []byte(rewritten), 0o600); err != nil {
		t.Fatal(err)
	}

	var cmd tea.Cmd
	m.knownHosts, _ = m.knownHosts.update(k("d"))
	m.knownHosts, cmd = m.knownHosts.update(k("d"))
	next, _ := m.Update(runCmd(cmd))
	m = next.(Model)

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

// While a forget waits for its answer, the hints show the keys that answer it:
// the question itself no longer lists them.
func TestKnownHosts_ConfirmHints(t *testing.T) {
	m := knownHostsModel{entries: []knownhosts.Entry{{Hosts: []string{"alpha.example"}, LineNum: 1}}}
	if strings.Contains(m.hints(), "confirm") {
		t.Fatalf("idle hints mention a confirmation: %q", m.hints())
	}
	m, _ = m.update(k("d"))
	if got := m.hints(); got != "d  confirm forget  ·  esc  cancel" {
		t.Errorf("hints during the forget question = %q", got)
	}
	if got := m.confirmPrompt(); got != "forget alpha.example?" {
		t.Errorf("question = %q, want %q", got, "forget alpha.example?")
	}
}

func TestKnownHosts_EmptyScreenNoCrash(t *testing.T) {
	m := knownHostsModel{width: 80, height: 20}
	// d on an empty list is a no-op and must not panic.
	m, cmd := m.update(k("d"))
	if cmd != nil || m.confirmForget {
		t.Fatal("d on empty list should do nothing")
	}
	if !strings.Contains(m.view(), "no known_hosts entries") {
		t.Fatalf("empty view missing placeholder:\n%s", m.view())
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
