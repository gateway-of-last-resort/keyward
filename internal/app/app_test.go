package app

import (
	"bytes"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	xagent "golang.org/x/crypto/ssh/agent"

	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

// A key the audit flags as too small must rotate into a strong one: the size
// is raised to 4096 for RSA (an already-strong size is kept) and ignored for
// other algorithms.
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
		if got := RotateBitSize(c.algo, c.in); got != c.want {
			t.Errorf("RotateBitSize(%q, %d) = %d, want %d", c.algo, c.in, got, c.want)
		}
	}
}

// The copied line goes into a terminal, where an escape sequence in the
// comment would run just as it would on screen.
func TestPublicKeyText(t *testing.T) {
	in := "ssh-ed25519 AAAA key\x1b]52;c;cHduZWQ=\x07@host\r\nsecond line\n"
	if got := PublicKeyText([]byte(in)); got != "ssh-ed25519 AAAA key]52;c;cHduZWQ=@host" {
		t.Errorf("got %q", got)
	}
}

func newVault(t *testing.T) (string, Vault) {
	t.Helper()
	vaultDir := filepath.Join(t.TempDir(), ".keyward")
	v, err := InitVault(vaultDir, filepath.Join(vaultDir, "master.key"), "pw")
	if err != nil {
		t.Fatal(err)
	}
	return vaultDir, v
}

// The background save writes the snapshot taken when Save was called, so an
// edit made while it runs can neither race its map read nor land early.
func TestMetaSaver_SavesTheSnapshot(t *testing.T) {
	vaultDir, v := newVault(t)
	st := storage.Store{Keys: map[string]storage.KeyMetadata{}}
	if err := storage.Put(&st, storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "snapshot"}); err != nil {
		t.Fatal(err)
	}
	write := (&MetaSaver{}).Save(&st, vaultDir, v.Identity)
	delete(st.Keys, "SHA256:x")
	st.Keys["SHA256:y"] = storage.KeyMetadata{Fingerprint: "SHA256:y"}
	if err := write(); err != nil {
		t.Fatal(err)
	}

	loaded, err := ReloadStore(vaultDir, v.Identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Get(loaded, "SHA256:x"); err != nil {
		t.Error("the snapshot's entry SHA256:x was not saved")
	}
	if _, err := storage.Get(loaded, "SHA256:y"); err == nil {
		t.Error("SHA256:y, added after the snapshot, must not be saved")
	}
}

// Saves run on separate goroutines, so a newer snapshot can reach the disk
// first; the older one must then be dropped. A nil saver still saves.
func TestMetaSaver_DropsStaleSnapshot(t *testing.T) {
	vaultDir, v := newVault(t)
	st := storage.Store{Keys: map[string]storage.KeyMetadata{}}
	ms := &MetaSaver{}

	st.Keys["SHA256:x"] = storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "old"}
	older := ms.Save(&st, vaultDir, v.Identity)
	st.Keys["SHA256:x"] = storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "new"}
	newer := ms.Save(&st, vaultDir, v.Identity)
	if err := newer(); err != nil {
		t.Fatal(err)
	}
	if err := older(); err != nil {
		t.Fatal(err)
	}
	loaded, err := ReloadStore(vaultDir, v.Identity)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Keys["SHA256:x"].Note; got != "new" {
		t.Fatalf("note on disk = %q, want the newer snapshot %q", got, "new")
	}

	var none *MetaSaver
	st.Keys["SHA256:x"] = storage.KeyMetadata{Fingerprint: "SHA256:x", Note: "unordered"}
	if err := none.Save(&st, vaultDir, v.Identity)(); err != nil {
		t.Fatal(err)
	}
}

func TestUnlockVault_WrongPassword(t *testing.T) {
	vaultDir, _ := newVault(t)
	if _, err := UnlockVault(vaultDir, filepath.Join(vaultDir, "master.key"), "nope"); !errors.Is(err, crypto.ErrWrongPassword) {
		t.Fatalf("err = %v, want ErrWrongPassword", err)
	}
}

// Failures a form can point at come back as a FieldError naming the field.
func TestFieldErrors(t *testing.T) {
	vaultDir, _ := newVault(t)
	sshDir := t.TempDir()
	gen := func(name string) error {
		_, err := GenerateKey(sshDir, keys.GenerateOptions{
			Algorithm: keys.AlgorithmEd25519, Filename: name, AllowEmptyPassphrase: true,
		})
		return err
	}
	if err := gen("id_a"); err != nil {
		t.Fatal(err)
	}
	_, missingDir := GenerateKey(filepath.Join(sshDir, "nope"), keys.GenerateOptions{
		Algorithm: keys.AlgorithmEd25519, Filename: "x", AllowEmptyPassphrase: true,
	})
	_, missingSrc := ImportKey(sshDir, filepath.Join(sshDir, "absent"), false)
	_, emptyDir := ResolveSSHDir("  ")
	_, fileDir := ResolveSSHDir(filepath.Join(sshDir, "id_a"))

	cases := []struct {
		name string
		err  error
		want Field
	}{
		{"generate over an existing key", gen("id_a"), FieldFilename},
		{"generate into a missing dir", missingDir, FieldDirectory},
		{"import a missing file", missingSrc, FieldPath},
		{"wrong current password", ChangePassword(filepath.Join(vaultDir, "master.key"), "bad", "new"), FieldCurrentPassword},
		{"empty ssh dir", emptyDir, FieldSSHDir},
		{"ssh dir that is a file", fileDir, FieldSSHDir},
	}
	for _, c := range cases {
		got, ok := FieldOf(c.err)
		if !ok || got != c.want {
			t.Errorf("%s: field = %q (%v), want %q; err = %v", c.name, got, ok, c.want, c.err)
		}
	}
	if _, ok := FieldOf(errors.New("plain")); ok {
		t.Error("a plain error has no field")
	}
}

func TestResolveSSHDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := os.Mkdir(filepath.Join(home, "dot"), 0700); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveSSHDir(" ~/dot ")
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(home, "dot") {
		t.Errorf("got %q, want the expanded absolute path", got)
	}
	if _, err := ResolveSSHDir(filepath.Join(home, "missing")); err == nil {
		t.Error("a missing directory must be refused")
	}
}

// The cache answers a repeated path without touching the disk again, which is
// the point of validating on every key press.
func TestStatCache(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "id_x")
	c := &StatCache{}
	if _, err := c.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("err = %v, want not-exist", err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Stat(path); !os.IsNotExist(err) {
		t.Error("a cached answer must not change until the cache is dropped")
	}
	if _, err := (&StatCache{}).Stat(path); err != nil {
		t.Errorf("a new cache reads the disk again: %v", err)
	}

	cfg := &config.Config{Blocks: []config.Block{{Pattern: "a", Tokens: []config.Token{
		{Type: config.HOST, Key: "Host", Value: "a"},
		{Type: config.PARAM, Key: "IdentityFile", Value: filepath.Join(dir, "gone")},
	}}}}
	if got := ValidateConfig(cfg, &StatCache{}); len(got) != 1 || !strings.Contains(got[0].Message, "does not exist") {
		t.Errorf("ValidateConfig = %+v, want the missing IdentityFile", got)
	}
	if ValidateConfig(nil, nil) != nil {
		t.Error("no config, no findings")
	}
}

func TestBackups_ListAndDelete(t *testing.T) {
	vaultDir := t.TempDir()
	dir := BackupDir(vaultDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"2026-01-01_10-00-00.tar.age", "2026-02-01_10-00-00.tar.age", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// An empty archive is a placeholder an interrupted backup left.
	if err := os.WriteFile(filepath.Join(dir, "2026-03-01_10-00-00.tar.age"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	got := ListBackups(vaultDir)
	if len(got) != 2 || got[0].Name != "2026-02-01_10-00-00.tar.age" || got[0].Size != 1 || got[0].Time.IsZero() {
		t.Fatalf("ListBackups = %+v, want the two archives newest first", got)
	}

	outside := filepath.Join(t.TempDir(), "x.tar.age")
	if err := os.WriteFile(outside, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := DeleteBackup(vaultDir, outside); !errors.Is(err, errNotABackup) {
		t.Errorf("deleting outside the backup dir: err = %v", err)
	}
	if err := DeleteBackup(vaultDir, filepath.Join(dir, "notes.txt")); !errors.Is(err, errNotABackup) {
		t.Errorf("deleting a non-archive: err = %v", err)
	}
	if err := DeleteBackup(vaultDir, got[0].Path); err != nil {
		t.Fatal(err)
	}
	if len(ListBackups(vaultDir)) != 1 {
		t.Error("the deleted backup is still listed")
	}
}

func TestRemoveLeftover_OnlyWorkingFiles(t *testing.T) {
	sshDir := t.TempDir()
	for _, name := range []string{"id_x.rotate-tmp", "config.pre-restore", "id_x"} {
		if err := os.WriteFile(filepath.Join(sshDir, name), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"id_x.rotate-tmp", "config.pre-restore"} {
		if err := RemoveLeftover(sshDir, filepath.Join(sshDir, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := RemoveLeftover(sshDir, filepath.Join(sshDir, "id_x")); !errors.Is(err, errNotLeftover) {
		t.Errorf("a key must not be removed as a leftover: err = %v", err)
	}
	other := t.TempDir()
	if err := RemoveLeftover(sshDir, filepath.Join(other, "id_x.rotate-tmp")); !errors.Is(err, errNotLeftover) {
		t.Errorf("a file outside the ssh dir must be refused: err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(sshDir, "id_x")); err != nil {
		t.Error("the key was removed")
	}
}

func TestUpdatePrefs_KeepsOtherFields(t *testing.T) {
	vaultDir := t.TempDir()
	if err := UpdatePrefs(vaultDir, func(p *storage.Prefs) { p.SSHDir = "/a" }); err != nil {
		t.Fatal(err)
	}
	if err := UpdatePrefs(vaultDir, func(p *storage.Prefs) {}); err != nil {
		t.Fatal(err)
	}
	if got := storage.LoadPrefs(vaultDir).SSHDir; got != "/a" {
		t.Errorf("SSHDir = %q after an unrelated update", got)
	}
}

// Without a system clipboard the text goes to the terminal as OSC 52; with
// neither there is a clear error instead of a silent no-op.
func TestClipboard_TerminalFallback(t *testing.T) {
	var out bytes.Buffer
	kind, err := Clipboard{term: &out}.Copy("ssh-ed25519 AAAA")
	if err != nil || kind != ClipboardTerminal {
		t.Fatalf("Copy = %v, %v", kind, err)
	}
	if !strings.HasPrefix(out.String(), "\x1b]52;c;") {
		t.Errorf("wrote %q, want an OSC 52 sequence", out.String())
	}
	if _, err := (Clipboard{}).Copy("x"); !errors.Is(err, ErrNoClipboard) {
		t.Errorf("no clipboard: err = %v", err)
	}
	if (Clipboard{}).Kind() != ClipboardNone || (Clipboard{term: &out}).Kind() != ClipboardTerminal {
		t.Error("Kind does not match what Copy would do")
	}
	if NewClipboard(&out).term != nil {
		t.Error("a writer that is not a terminal must not get OSC 52")
	}
}

func TestLoad(t *testing.T) {
	sshDir := t.TempDir()
	if _, err := GenerateKey(sshDir, keys.GenerateOptions{
		Algorithm: keys.AlgorithmEd25519, Filename: "id_ed25519", AllowEmptyPassphrase: true,
	}); err != nil {
		t.Fatal(err)
	}
	snap, err := Load(sshDir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Keys) != 1 || snap.Config != nil || snap.Report.Grade == "" {
		t.Errorf("Load = %d keys, config %v, grade %q", len(snap.Keys), snap.Config, snap.Report.Grade)
	}
	if _, err := Load(filepath.Join(sshDir, "missing"), ""); err == nil {
		t.Error("a missing key directory is an error, so the caller keeps its state")
	}
}

// A theme saved by the TUI must survive a later SSH-dir change and the other
// way round: each writer changes only its own field.
func TestUpdatePrefs_ThemeAndSSHDirCoexist(t *testing.T) {
	vaultDir := t.TempDir()
	if err := UpdatePrefs(vaultDir, func(p *storage.Prefs) { p.Theme = "default" }); err != nil {
		t.Fatal(err)
	}
	if err := UpdatePrefs(vaultDir, func(p *storage.Prefs) { p.SSHDir = "/b" }); err != nil {
		t.Fatal(err)
	}
	if got := LoadPrefs(vaultDir); got.Theme != "default" || got.SSHDir != "/b" {
		t.Errorf("prefs = %+v", got)
	}
}

// privateAgent serves an in-memory ssh-agent on a socket of its own and
// points SSH_AUTH_SOCK at it, so a test never touches the user's agent.
func privateAgent(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no ssh-agent support on Windows")
	}
	dir, err := os.MkdirTemp("", "kwa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	keyring := xagent.NewKeyring()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = xagent.ServeAgent(keyring, c) }()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(dir, "s"))
}

// A wrong passphrase for the agent is blamed on the passphrase field; the
// right one loads the key.
func TestAddToAgent_WrongPassphraseIsAFieldError(t *testing.T) {
	privateAgent(t)
	dir := t.TempDir()
	k, err := GenerateKey(dir, keys.GenerateOptions{Algorithm: keys.AlgorithmEd25519, Filename: "k", Passphrase: []byte("right")})
	if err != nil {
		t.Fatal(err)
	}
	err = AddToAgent(k, []byte("wrong"))
	if f, ok := FieldOf(err); !ok || f != FieldPassphrase {
		t.Fatalf("err = %v, field %q", err, f)
	}
	if err := AddToAgent(k, []byte("right")); err != nil {
		t.Fatal(err)
	}
	if st := AgentState(); !st.Available || !st.Loaded[k.Fingerprint] {
		t.Errorf("agent state after adding: %+v", st)
	}
}

// A config that exists is never replaced by an empty one, whatever the screen
// believed: one that cannot be read, a directory in its place, one that
// appeared after the last scan.
func TestCreateConfig_NeverReplacesAFile(t *testing.T) {
	t.Run("file appeared", func(t *testing.T) {
		dir := t.TempDir()
		body := []byte("Host keep\n    User me\n")
		if err := os.WriteFile(filepath.Join(dir, "config"), body, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := CreateConfig(dir); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("CreateConfig over an existing file: err = %v, want fs.ErrExist", err)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "config")); !bytes.Equal(got, body) {
			t.Fatalf("existing config changed to %q", got)
		}
	})
	t.Run("symlink to nothing", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need privileges on Windows")
		}
		dir := t.TempDir()
		target := filepath.Join(dir, "dotfiles", "ssh_config")
		if err := os.Mkdir(filepath.Dir(target), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("dotfiles/ssh_config", filepath.Join(dir, "config")); err != nil {
			t.Fatal(err)
		}
		if _, err := CreateConfig(dir); err != nil {
			t.Fatalf("CreateConfig through a dangling link: %v", err)
		}
		if fi, err := os.Lstat(filepath.Join(dir, "config")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("the link must stay a link: %v", err)
		}
		if _, err := os.Stat(target); err != nil {
			t.Fatalf("the link's target must now exist: %v", err)
		}
	})
	t.Run("none yet", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), ".ssh")
		c, err := CreateConfig(dir)
		if err != nil || c == nil || len(c.Blocks) != 0 {
			t.Fatalf("CreateConfig in a fresh dir: %v, %+v", err, c)
		}
	})
}

func TestLoad_UnreadableConfigIsAnError(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		s, err := Load(t.TempDir(), "")
		if err != nil || s.Config != nil || s.ConfigErr != nil {
			t.Fatalf("no config: snapshot err %v, Config %v, ConfigErr %v", err, s.Config, s.ConfigErr)
		}
	})
	t.Run("a directory in its place", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "config"), 0700); err != nil {
			t.Fatal(err)
		}
		s, err := Load(dir, "")
		if err != nil || s.Config != nil || s.ConfigErr == nil {
			t.Fatalf("config is a directory: snapshot err %v, Config %v, ConfigErr %v", err, s.Config, s.ConfigErr)
		}
	})
	t.Run("no read permission", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("mode 000 does not stop reading here")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "config")
		if err := os.WriteFile(path, []byte("Host x\n"), 0000); err != nil {
			t.Fatal(err)
		}
		s, err := Load(dir, "")
		if err != nil || s.Config != nil || !errors.Is(s.ConfigErr, fs.ErrPermission) {
			t.Fatalf("unreadable config: snapshot err %v, Config %v, ConfigErr %v", err, s.Config, s.ConfigErr)
		}
	})
}

// Load validates the config once and hands over the file checks, so the
// screen can validate it again without touching the disk.
func TestLoad_CarriesConfigStats(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte("Host a\n    IdentityFile ~/.ssh/none\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(dir, "")
	if err != nil || s.Config == nil || s.ConfigStats == nil || len(s.ConfigStats.m) == 0 {
		t.Fatalf("Load: err %v, ConfigStats %+v", err, s.ConfigStats)
	}
}

// A socket nothing listens on is a missing agent, not an unset variable.
func TestAgentState_NothingListens(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no ssh-agent support on Windows")
	}
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "agent.sock"))
	if st := AgentState(); st.Available || st.Note != "no agent answers at SSH_AUTH_SOCK" {
		t.Errorf("AgentState = %+v", st)
	}
}
