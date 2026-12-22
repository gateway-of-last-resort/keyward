package audit_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
)

// runConfigAudit runs the audit against a parsed config (no keys) rooted at
// sshDir and returns the finding messages.
func runConfigAudit(t *testing.T, cfgText, sshDir string) []audit.AuditResult {
	t.Helper()
	c := config.ParseBytes("config", []byte(cfgText))
	return audit.Run(nil, &c, sshDir).Results
}

func hasMessage(results []audit.AuditResult, substr string) (audit.Severity, bool) {
	for _, r := range results {
		if strings.Contains(r.Message, substr) {
			return r.Severity, true
		}
	}
	return "", false
}

// TestCheckPermissions_UnparseablePrivateKey pins that a private file which is
// present but cannot be parsed yields exactly one finding, and that the finding
// carries a path.
//
// Regression: keys.Parse leaves PrivateKeyPath empty for such a file while
// IsPublicOnly stays false (the file does exist), so checkPermissions used to
// call os.Stat("") and append a second "Private key does not exist or damaged"
// warning with no KeyPath, which the CLI rendered as a bare "key:".
func TestCheckPermissions_UnparseablePrivateKey(t *testing.T) {
	dir := t.TempDir()

	// A valid .pub so the pair is discovered at all, plus a private half with
	// junk ahead of the PEM header so it cannot be parsed.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "id_junk.pub"), ssh.MarshalAuthorizedKey(sshPub), 0600); err != nil {
		t.Fatal(err)
	}
	junk := "JUNK BEFORE HEADER\n-----BEGIN OPENSSH PRIVATE KEY-----\nnot base64\n"
	if err := os.WriteFile(filepath.Join(dir, "id_junk"), []byte(junk), 0600); err != nil {
		t.Fatal(err)
	}

	ks, err := keys.Parse(dir)
	if err != nil {
		t.Fatal(err)
	}
	results := audit.Run(ks, nil, dir).Results

	if _, found := hasMessage(results, "not recognized"); !found {
		t.Error("want the unparseable private key reported as not recognized")
	}
	if _, found := hasMessage(results, "Private key does not exist or damaged"); found {
		t.Error("unparseable private key must not also be reported as missing or damaged")
	}
	for _, r := range results {
		if r.Category == audit.CategoryKey && r.KeyPath == "" {
			t.Errorf("key finding has no KeyPath: %q", r.Message)
		}
	}
}

// TestCheckKeyLinkedToHost_UnparseablePrivate pins a behaviour change that came
// with filing findings under the private file: IdentityFile names the private
// key, so a key whose private half is unparseable can now be matched to a host.
// Before, it was resolved to its .pub and therefore always reported unlinked.
func TestCheckKeyLinkedToHost_UnparseablePrivate(t *testing.T) {
	tests := []struct {
		name       string
		cfg        string
		wantLinked bool
	}{
		{
			name:       "referenced by IdentityFile",
			cfg:        "Host h\n    IdentityFile %s\n",
			wantLinked: true,
		},
		{
			name: "not referenced",
			cfg:  "Host h\n    HostName example.com\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			priv := filepath.Join(dir, "id_junk")
			if err := os.WriteFile(priv, []byte("JUNK\n"), 0600); err != nil {
				t.Fatal(err)
			}
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			sshPub, err := ssh.NewPublicKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(priv+".pub", ssh.MarshalAuthorizedKey(sshPub), 0600); err != nil {
				t.Fatal(err)
			}

			ks, err := keys.Parse(dir)
			if err != nil {
				t.Fatal(err)
			}
			if ks[0].UnparsedPrivatePath == "" {
				t.Fatal("fixture did not produce an unparseable private half")
			}

			c := config.ParseBytes("config", []byte(strings.Replace(tt.cfg, "%s", priv, 1)))
			results := audit.Run(ks, &c, dir).Results

			_, unlinked := hasMessage(results, "key not linked to any host")
			if unlinked == tt.wantLinked {
				t.Errorf("unlinked finding present = %v, want %v", unlinked, !tt.wantLinked)
			}
		})
	}
}

// TestIdentityFileInGlobalBlock covers an IdentityFile declared before the first
// Host, which applies to every host: the key it names must count as linked, and
// a global path that does not exist must still be reported. Both checks used to
// walk cfg.Blocks only, so a globally declared key was reported unlinked and a
// missing one went unnoticed.
func TestIdentityFileInGlobalBlock(t *testing.T) {
	t.Run("key is linked", func(t *testing.T) {
		dir := t.TempDir()
		// An unparseable private half is enough here: the key is still
		// discovered, is not public-only, and resolves to the private file.
		priv := filepath.Join(dir, "id_global")
		if err := os.WriteFile(priv, []byte("JUNK\n"), 0600); err != nil {
			t.Fatal(err)
		}
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sshPub, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(priv+".pub", ssh.MarshalAuthorizedKey(sshPub), 0600); err != nil {
			t.Fatal(err)
		}

		ks, err := keys.Parse(dir)
		if err != nil {
			t.Fatal(err)
		}
		c := config.ParseBytes("config", []byte("IdentityFile "+priv+"\n\nHost h\n    HostName example.com\n"))
		results := audit.Run(ks, &c, dir).Results

		if _, unlinked := hasMessage(results, "key not linked to any host"); unlinked {
			t.Error("a key named by a global IdentityFile must count as linked")
		}
	})

	t.Run("missing path is reported", func(t *testing.T) {
		dir := t.TempDir()
		cfg := "IdentityFile " + filepath.Join(dir, "absent") + "\n\nHost h\n"

		sev, found := hasMessage(runConfigAudit(t, cfg, dir), "Identity file does not exist")
		if !found {
			t.Fatal("expected a finding for a missing global IdentityFile")
		}
		if sev != audit.Warning {
			t.Errorf("severity = %s, want WARNING", sev)
		}
	})
}

func TestCheckForwardAgent(t *testing.T) {
	dir := t.TempDir()

	sev, found := hasMessage(runConfigAudit(t, "Host bastion\n    ForwardAgent yes\n", dir), "ForwardAgent is enabled")
	if !found {
		t.Fatal("expected ForwardAgent finding")
	}
	if sev != audit.Warning {
		t.Errorf("severity = %s, want WARNING", sev)
	}

	if _, found := hasMessage(runConfigAudit(t, "Host bastion\n    ForwardAgent no\n", dir), "ForwardAgent is enabled"); found {
		t.Error("ForwardAgent no should not be flagged")
	}
}

// A finding about a config line names the file, the line and the block, so it
// can be found among many hosts.
func TestAudit_ConfigFindingsSayWhere(t *testing.T) {
	cfg := strings.Join([]string{
		"ForwardAgent yes",
		"",
		"Host web",
		"    User git",
		"    StrictHostKeyChecking no",
		"Match user root",
		"    ForwardAgent yes",
		"Host lab *.lab",
		"    UserKnownHostsFile ~/.ssh/known_hosts",
		"    UserKnownHostsFile /dev/null",
		"",
	}, "\n")
	want := map[string]int{
		"ForwardAgent is enabled for every host":                                              1,
		"StrictHostKeyChecking is disabled for Host web":                                      5,
		"ForwardAgent is enabled for Match user root":                                         7,
		"UserKnownHostsFile is /dev/null for Host lab *.lab (host-key verification disabled)": 10,
	}
	got := map[string]int{}
	for _, r := range runConfigAudit(t, cfg, t.TempDir()) {
		if r.Line == 0 {
			continue
		}
		got[r.Message] = r.Line
		if r.KeyPath != "config" {
			t.Errorf("%q: path = %q, want the config file", r.Message, r.KeyPath)
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("findings with a line:\n got %v\nwant %v", got, want)
	}
}

func TestCheckUserKnownHostsDevNull(t *testing.T) {
	dir := t.TempDir()

	sev, found := hasMessage(runConfigAudit(t, "Host x\n    UserKnownHostsFile /dev/null\n", dir), "UserKnownHostsFile is /dev/null")
	if !found {
		t.Fatal("expected /dev/null finding")
	}
	if sev != audit.Critical {
		t.Errorf("severity = %s, want CRITICAL", sev)
	}

	if _, found := hasMessage(runConfigAudit(t, "Host x\n    UserKnownHostsFile ~/.ssh/known_hosts\n", dir), "UserKnownHostsFile is /dev/null"); found {
		t.Error("a normal known_hosts path should not be flagged")
	}
}

// TestPlatformPermissionModel checks the consolidated Windows behaviour: where
// POSIX permission bits aren't enforceable the audit emits exactly one Info
// describing the ACL model, and on POSIX platforms that Info is absent (the real
// 0600/0700/0o077 checks run instead).
func TestPlatformPermissionModel(t *testing.T) {
	dir := t.TempDir()

	sev, found := hasMessage(runConfigAudit(t, "Host x\n", dir), "NTFS ACLs")
	if runtime.GOOS == "windows" {
		if !found {
			t.Fatal("expected the Windows permission-model Info")
		}
		if sev != audit.Info {
			t.Errorf("severity = %s, want INFO", sev)
		}
	} else if found {
		t.Error("permission-model Info must not appear on POSIX platforms")
	}
}

// TestCheckUserKnownHostsDevNull_MultiValueAndQuoted covers the bypass fix: a
// /dev/null listed among several paths, or quoted, must still be flagged, while a
// genuine path is not.
func TestCheckUserKnownHostsDevNull_MultiValueAndQuoted(t *testing.T) {
	dir := t.TempDir()
	for _, cfg := range []string{
		"Host x\n    UserKnownHostsFile /dev/null ~/.ssh/known_hosts\n",
		"Host x\n    UserKnownHostsFile \"/dev/null\"\n",
	} {
		sev, found := hasMessage(runConfigAudit(t, cfg, dir), "UserKnownHostsFile is /dev/null")
		if !found {
			t.Errorf("%q: /dev/null not detected", cfg)
		} else if sev != audit.Critical {
			t.Errorf("%q: severity = %s, want CRITICAL", cfg, sev)
		}
	}
	if _, found := hasMessage(runConfigAudit(t, "Host x\n    UserKnownHostsFile ~/.ssh/known_hosts\n", dir), "UserKnownHostsFile is /dev/null"); found {
		t.Error("a genuine known_hosts path must not be flagged")
	}
}

func TestCheckConfigPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host x\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sev, found := hasMessage(runConfigAudit(t, "Host x\n", dir), "SSH config is accessible by group/others")
	if !found {
		t.Fatal("expected config-permissions finding for 0644 config")
	}
	if sev != audit.Warning {
		t.Errorf("severity = %s, want WARNING", sev)
	}

	// Tightening to 0600 clears it.
	if err := os.Chmod(cfgPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, found := hasMessage(runConfigAudit(t, "Host x\n", dir), "SSH config is accessible by group/others"); found {
		t.Error("0600 config should not be flagged")
	}
}

// Keyward can only rotate into Ed25519 or RSA, so the "too old" finding must not
// tell the owner of an ECDSA key to rotate it with Keyward.
func TestCheckAge_FixMatchesRotationSupport(t *testing.T) {
	old := time.Now().AddDate(-2, 0, 0)
	tests := []struct {
		algorithm string
		wantFix   string
	}{
		{"ssh-ed25519", "rotate this key"},
		{"ssh-rsa", "rotate this key"},
		{"ecdsa-sha2-nistp256", "Generate a new Ed25519 key"},
		{"sk-ssh-ed25519@openssh.com", "Generate a new Ed25519 key"},
	}
	for _, tt := range tests {
		t.Run(tt.algorithm, func(t *testing.T) {
			k := keys.Key{PublicKeyPath: "/ssh/id.pub", IsPublicOnly: true, Algorithm: tt.algorithm, ModifiedAt: old}
			var fix string
			for _, r := range audit.Run([]keys.Key{k}, nil, t.TempDir()).Results {
				if r.Message == "Key is too old" {
					fix = r.Fix
				}
			}
			if !strings.Contains(fix, tt.wantFix) {
				t.Errorf("fix = %q, want it to contain %q", fix, tt.wantFix)
			}
		})
	}
}

// IdentityFile values that name no fixed file ("none", connection-dependent %h)
// must not be reported missing, and a quoted path must resolve like ssh does.
func TestCheckIdentityFile_SpecialValues(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "my key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := "Host a\n    IdentityFile none\n" +
		"Host b\n    IdentityFile ~/.ssh/%h_key\n" +
		"Host c\n    IdentityFile \"~/.ssh/my key\"\n"
	if sev, found := hasMessage(runConfigAudit(t, cfg, sshDir), "Identity file does not exist"); found {
		t.Errorf("unexpected %s 'Identity file does not exist' finding", sev)
	}
}

// ssh offers id_ed25519, id_rsa and the other default names without any
// IdentityFile, so such a key is not unused just because no host names it.
func TestAudit_DefaultIdentityNamesAreNotUnlinked(t *testing.T) {
	tests := []struct {
		name         string
		wantUnlinked bool
	}{
		{"id_ed25519", false},
		{"id_rsa", false},
		{"work_ed25519", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := keys.GenerateKeys(dir, keys.GenerateOptions{
				Algorithm: keys.AlgorithmEd25519, Filename: tt.name, Passphrase: []byte("pw"),
			}); err != nil {
				t.Fatal(err)
			}
			ks, err := keys.Parse(dir)
			if err != nil {
				t.Fatal(err)
			}
			c := config.ParseBytes("config", []byte("Host h\n    HostName example.com\n"))
			results := audit.Run(ks, &c, dir).Results

			if _, unlinked := hasMessage(results, "key not linked to any host"); unlinked != tt.wantUnlinked {
				t.Errorf("unlinked = %v, want %v", unlinked, tt.wantUnlinked)
			}
		})
	}
}

// The key list's Hosts line and the audit must agree: an IdentityFile naming
// the .pub links the key (ssh loads the private half next to it), and a file
// that is not a readable key gets no advice to link it.
func TestAudit_LinkedThroughPubAndUnrecognizedFiles(t *testing.T) {
	dir := t.TempDir()
	if _, err := keys.GenerateKeys(dir, keys.GenerateOptions{
		Algorithm: keys.AlgorithmEd25519, Filename: "work_key", Passphrase: []byte("pw"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "id_broken"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	ks, err := keys.Parse(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := "Host a\n    IdentityFile " + filepath.ToSlash(filepath.Join(dir, "work_key.pub")) + "\n"
	c := config.ParseBytes("config", []byte(cfg))

	for _, r := range audit.Run(ks, &c, dir).Results {
		if r.Message == "key not linked to any host" {
			t.Errorf("%s reported as not linked", r.KeyPath)
		}
	}
}

// writeCert signs a user certificate for sshPub, or a fresh key when it is
// nil, and writes it the way ssh-keygen does, as <name>-cert.pub.
func writeCert(t *testing.T, dir, name string, validBefore time.Time, sshPub ssh.PublicKey) {
	t.Helper()
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	if sshPub == nil {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if sshPub, err = ssh.NewPublicKey(pub); err != nil {
			t.Fatal(err)
		}
	}
	cert := &ssh.Certificate{
		Key: sshPub, CertType: ssh.UserCert, KeyId: "test", ValidPrincipals: []string{"user"},
		ValidAfter: uint64(time.Now().Add(-time.Hour).Unix()), ValidBefore: uint64(validBefore.Unix()),
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+"-cert.pub"), ssh.MarshalAuthorizedKey(cert), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestAudit_CertificateExpiry(t *testing.T) {
	tests := []struct {
		name     string
		validFor time.Duration
		message  string
		severity audit.Severity
	}{
		{"expired", -24 * time.Hour, "SSH certificate expired on", audit.Warning},
		{"expiring soon", 3 * 24 * time.Hour, "SSH certificate expires on", audit.Info},
		{"valid for a year", 365 * 24 * time.Hour, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeCert(t, dir, "id_ed25519", time.Now().Add(tt.validFor), nil)
			ks, err := keys.Parse(dir)
			if err != nil {
				t.Fatal(err)
			}
			results := audit.Run(ks, nil, dir).Results

			sev, found := hasMessage(results, "SSH certificate")
			if tt.message == "" {
				if found {
					t.Fatalf("a valid certificate produced a finding: %+v", results)
				}
				return
			}
			if _, ok := hasMessage(results, tt.message); !ok || sev != tt.severity {
				t.Fatalf("want %q at %s, got severity %q in %+v", tt.message, tt.severity, sev, results)
			}
		})
	}
}

// ssh pairs <name>-cert.pub with <name> by file name, so after a rotation the
// certificate still sits next to the key but no longer fits it.
func TestAudit_CertificateForAnotherKey(t *testing.T) {
	for _, tt := range []struct {
		name    string
		ownKey  bool
		wantHit bool
	}{
		{"issued for the key next to it", true, false},
		{"issued for another key", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := keys.GenerateKeys(dir, keys.GenerateOptions{
				Algorithm: keys.AlgorithmEd25519, Filename: "work_key", Passphrase: []byte("pw"),
			}); err != nil {
				t.Fatal(err)
			}
			var own ssh.PublicKey
			if tt.ownKey {
				data, err := os.ReadFile(filepath.Join(dir, "work_key.pub"))
				if err != nil {
					t.Fatal(err)
				}
				if own, _, _, _, err = ssh.ParseAuthorizedKey(data); err != nil {
					t.Fatal(err)
				}
			}
			writeCert(t, dir, "work_key", time.Now().Add(365*24*time.Hour), own)
			ks, err := keys.Parse(dir)
			if err != nil {
				t.Fatal(err)
			}
			sev, hit := hasMessage(audit.Run(ks, nil, dir).Results, "SSH certificate is for another key")
			if hit != tt.wantHit || hit && sev != audit.Warning {
				t.Errorf("finding = %v (%s), want %v", hit, sev, tt.wantHit)
			}
		})
	}
}

// Two files holding one key share a fingerprint, and with it their tags and
// notes in the vault, so the copy is worth pointing out.
func TestAudit_DuplicateKeys(t *testing.T) {
	dir := t.TempDir()
	if _, err := keys.GenerateKeys(dir, keys.GenerateOptions{
		Algorithm: keys.AlgorithmEd25519, Filename: "id_main", Passphrase: []byte("pw"),
	}); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", ".pub"} {
		data, err := os.ReadFile(filepath.Join(dir, "id_main"+suffix))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "id_main_copy"+suffix), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ks, err := keys.Parse(dir)
	if err != nil {
		t.Fatal(err)
	}

	var dups []audit.AuditResult
	for _, r := range audit.Run(ks, nil, dir).Results {
		if strings.HasPrefix(r.Message, "Same key as") {
			dups = append(dups, r)
		}
	}
	if len(dups) != 1 || filepath.Base(dups[0].KeyPath) != "id_main_copy" || dups[0].Message != "Same key as id_main" {
		t.Fatalf("duplicates = %+v, want one finding on id_main_copy", dups)
	}
}

// An agent socket others can connect to lets them use the loaded keys, unless
// a directory on the way to it keeps them out.
func TestAudit_AgentSocketPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the agent check does not run on Windows")
	}
	// t.TempDir is inside a private directory on macOS, so the open cases need
	// a base every user can pass through.
	base, err := os.MkdirTemp("/tmp", "keyward-agent-")
	if err != nil {
		t.Skip("no /tmp to build an open path in")
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name                     string
		outerMode, dirMode, mode os.FileMode
		want                     bool
	}{
		{"private socket", 0o755, 0o755, 0o600, false},
		{"open socket in a private directory", 0o755, 0o700, 0o666, false},
		{"open socket in an open directory", 0o755, 0o755, 0o666, true},
		{"open directory inside a private one", 0o700, 0o755, 0o666, false},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outer := filepath.Join(base, fmt.Sprint(i))
			dir := filepath.Join(outer, "agent")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			// The check only reads modes, so a plain file stands in for the socket.
			sock := filepath.Join(dir, "agent.sock")
			if err := os.WriteFile(sock, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			for path, mode := range map[string]os.FileMode{sock: tt.mode, dir: tt.dirMode, outer: tt.outerMode} {
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("SSH_AUTH_SOCK", sock)

			_, got := hasMessage(audit.Run(nil, nil, t.TempDir()).Results, "ssh-agent socket is accessible")
			if got != tt.want {
				t.Errorf("finding = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAudit_TrailingComments(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "k1"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	results := runConfigAudit(t, "Host a # lab\n    IdentityFile ~/.ssh/k1 # work\n    StrictHostKeyChecking no # lab\n", sshDir)
	if _, found := hasMessage(results, "StrictHostKeyChecking is disabled"); !found {
		t.Error("StrictHostKeyChecking no with a comment was not flagged")
	}
	if sev, found := hasMessage(results, "Identity file does not exist"); found {
		t.Errorf("unexpected %s 'Identity file does not exist' finding", sev)
	}
}

func TestAudit_QuotedAndTrueFalseValues(t *testing.T) {
	dir := t.TempDir()
	for _, cfg := range []string{
		"Host a\n    StrictHostKeyChecking false\n",
		"Host a\n    StrictHostKeyChecking \"no\"\n",
	} {
		if _, found := hasMessage(runConfigAudit(t, cfg, dir), "StrictHostKeyChecking is disabled"); !found {
			t.Errorf("not flagged: %q", cfg)
		}
	}
	for _, cfg := range []string{"Host a\n    ForwardAgent true\n", "Host a\n    ForwardAgent \"yes\"\n"} {
		if _, found := hasMessage(runConfigAudit(t, cfg, dir), "ForwardAgent is enabled"); !found {
			t.Errorf("not flagged: %q", cfg)
		}
	}
}

// Working files an interrupted operation left behind are hidden from the key
// list and backups, so the audit is where they show up.
func TestAudit_LeftoverFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"id_work.rotate-tmp", ".tmp-123", "config", "config.pre-restore", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, r := range audit.Run(nil, nil, dir).Results {
		if r.Message == "Leftover file from an interrupted operation" {
			got = append(got, filepath.Base(r.KeyPath))
			hasRm := strings.Contains(r.Fix, "rm "+r.KeyPath)
			if hasRm == (runtime.GOOS == "windows") {
				t.Errorf("fix on %s: %q", runtime.GOOS, r.Fix)
			}
		}
	}
	if strings.Join(got, ",") != ".tmp-123,config.pre-restore,id_work.rotate-tmp" {
		t.Errorf("leftovers reported: %v", got)
	}
}

// An interrupted restore of an older keyward could leave a file only under its
// .pre-restore name. Removing that would lose it, so the advice is to rename it.
func TestAudit_SetAsideFileWithoutItsOriginal(t *testing.T) {
	dir := t.TempDir()
	set := filepath.Join(dir, "id_work.pre-restore")
	if err := os.WriteFile(set, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var found []audit.AuditResult
	for _, r := range audit.Run(nil, nil, dir).Results {
		if r.KeyPath == set {
			found = append(found, r)
		}
	}
	if len(found) != 1 || found[0].Message != audit.MessageSetAside || found[0].Severity != audit.Warning {
		t.Fatalf("findings for the file set aside: %+v", found)
	}
	want := "mv " + set + " " + filepath.Join(dir, "id_work")
	if runtime.GOOS == "windows" {
		want = "id_work"
	}
	if fix := found[0].Fix; !strings.Contains(fix, want) || strings.Contains(fix, "rm ") {
		t.Errorf("fix = %q, want it to put the file back", fix)
	}
}

// A rotation or restore interrupted between the two halves leaves a private
// key next to another key's .pub.
func TestAudit_PublicHalfOfAnotherKey(t *testing.T) {
	const message = "Public key file does not match the private key"
	legacyPEM := func(t *testing.T, path string) {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		//nolint:staticcheck // the legacy encryption is the case under test
		block, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key), []byte("pw"), x509.PEMCipherAES256)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name       string
		passphrase string
		otherPub   bool
		legacy     bool
		wantHit    bool
	}{
		{name: "own pub", wantHit: false},
		{name: "own pub, protected key", passphrase: "pw", wantHit: false},
		{name: "another key's pub", otherPub: true, wantHit: true},
		{name: "another key's pub, protected key", passphrase: "pw", otherPub: true, wantHit: true},
		{name: "protected PEM does not reveal its public half", legacy: true, otherPub: true, wantHit: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			priv := filepath.Join(dir, "work_key")
			opts := keys.GenerateOptions{Algorithm: keys.AlgorithmEd25519, Filename: "work_key", AllowEmptyPassphrase: tt.passphrase == ""}
			opts.Passphrase = []byte(tt.passphrase)
			if _, err := keys.GenerateKeys(dir, opts); err != nil {
				t.Fatal(err)
			}
			if tt.otherPub {
				other := t.TempDir()
				opts.Passphrase = []byte(tt.passphrase) // GenerateKeys zeroed the first one
				if _, err := keys.GenerateKeys(other, opts); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(filepath.Join(other, "work_key.pub"))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(priv+".pub", data, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tt.legacy {
				legacyPEM(t, priv)
			}
			ks, err := keys.Parse(dir)
			if err != nil {
				t.Fatal(err)
			}
			var hits []audit.AuditResult
			for _, r := range audit.Run(ks, nil, dir).Results {
				if r.Message == message {
					hits = append(hits, r)
				}
			}
			if !tt.wantHit {
				if len(hits) != 0 {
					t.Errorf("unexpected finding: %+v", hits)
				}
				return
			}
			want := "ssh-keygen -y -f " + priv + " > " + priv + ".pub"
			if runtime.GOOS == "windows" {
				want = "ssh-keygen -y"
			}
			if len(hits) != 1 || hits[0].KeyPath != priv || hits[0].Severity != audit.Warning ||
				!strings.Contains(hits[0].Fix, want) {
				t.Errorf("findings = %+v", hits)
			}
		})
	}
}

// The commands the audit suggests are pasted into a shell. Unquoted, a name
// with a space turned "rm work laptop.rotate-tmp" into the removal of the key
// "work", and the redirect of ssh-keygen emptied it.
func TestAudit_SuggestedCommandsHitOnlyTheirFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no POSIX commands are suggested on Windows")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("needs bash")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("needs ssh-keygen")
	}
	generate := func(t *testing.T, dir, name string) {
		t.Helper()
		if _, err := keys.GenerateKeys(dir, keys.GenerateOptions{
			Algorithm: keys.AlgorithmEd25519, Filename: name, AllowEmptyPassphrase: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(t *testing.T, path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, name := range []string{
		"work laptop", "work  laptop", "work;laptop", "work>laptop", "work&laptop", "work's", "work$(rm work)", "work*", "work\tlaptop", `work\laptop`, "work~", "работа 1",
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "my keys")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			work, key := filepath.Join(dir, "work"), filepath.Join(dir, name)
			generate(t, dir, "work")
			generate(t, dir, "k1")
			generate(t, dir, "k2")
			for from, to := range map[string]string{
				"k1": key, "k2.pub": key + ".pub", "k1.pub": key + ".rotate-tmp", "k2": key + "2.pre-restore",
			} {
				if err := os.Rename(filepath.Join(dir, from), to); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(key, 0o640); err != nil {
				t.Fatal(err)
			}
			before := read(t, work) + read(t, work+".pub")
			private, aside := read(t, key), read(t, key+"2.pre-restore")

			scan := func() map[string]string {
				ks, err := keys.Parse(dir)
				if err != nil {
					t.Fatal(err)
				}
				out := map[string]string{}
				for _, r := range audit.Run(ks, nil, dir).Results {
					for _, cmd := range []string{"chmod ", "ssh-keygen ", "mv ", "rm "} {
						if _, rest, ok := strings.Cut(" "+r.Fix, " "+cmd); ok {
							// Wrapping on screen joins runs of spaces.
							out[cmd] = cmd + strings.Join(strings.Fields(rest), " ")
						}
					}
				}
				return out
			}
			suggested := scan()
			if len(suggested) != 4 {
				t.Fatalf("suggested commands: %q, want chmod, ssh-keygen, mv and rm", suggested)
			}
			for _, cmd := range []string{"chmod ", "ssh-keygen ", "mv ", "rm "} {
				c := exec.Command(bash, "-c", suggested[cmd])
				c.Dir = dir
				if out, err := c.CombinedOutput(); err != nil {
					t.Errorf("%s: %v\n%s", suggested[cmd], err, out)
				}
			}
			if left := scan(); len(left) != 0 {
				t.Errorf("still suggested after running them: %q", left)
			}
			if read(t, work)+read(t, work+".pub") != before {
				t.Error("a command for another file changed the key work")
			}
			if read(t, key) != private || read(t, key+"2") != aside {
				t.Error("a private key changed")
			}
		})
	}
}
