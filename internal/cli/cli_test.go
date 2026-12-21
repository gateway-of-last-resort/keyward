package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
)

// withTempHome points LoadEnv's home resolution at an empty temp dir for the
// duration of a test.
func withTempHome(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	orig := osUserHomeDir
	osUserHomeDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { osUserHomeDir = orig })
}

func run(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = Run("v9.9.9", args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRun_NoArgs(t *testing.T) {
	code, _, stderr := run(t)
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "Usage:") {
		t.Errorf("expected usage on stderr, got %q", stderr)
	}
}

func TestRun_Version(t *testing.T) {
	code, stdout, _ := run(t, "version")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(stdout, "keyward v9.9.9") {
		t.Errorf("version output = %q", stdout)
	}
}

func TestRun_Help(t *testing.T) {
	code, stdout, _ := run(t, "--help")
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(stdout, "Commands:") {
		t.Errorf("help output = %q", stdout)
	}
}

func TestRun_UnknownCommand(t *testing.T) {
	code, _, stderr := run(t, "bogus")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "unknown command") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestAudit_InvalidFailOn(t *testing.T) {
	// Bad --fail-on is a usage error, rejected before any filesystem work.
	code, _, stderr := run(t, "audit", "--fail-on=bogus")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "invalid --fail-on") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestAudit_JSONEmptyHome(t *testing.T) {
	withTempHome(t)
	code, stdout, stderr := run(t, "audit", "--json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, stdout)
	}
	if _, ok := report["grade"]; !ok {
		t.Errorf("json missing grade key: %s", stdout)
	}
}

func TestList_JSONEmptyHome(t *testing.T) {
	withTempHome(t)
	code, stdout, stderr := run(t, "list", "--json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	var infos []keyInfo
	if err := json.Unmarshal([]byte(stdout), &infos); err != nil {
		t.Fatalf("output is not valid JSON array: %v\n%s", err, stdout)
	}
	if len(infos) != 0 {
		t.Errorf("expected no keys in empty home, got %d", len(infos))
	}
}

// Keys without a usable private file still have a path: list used to print the
// empty PrivateKeyPath for them, so a public-only key had "path": "" and an
// unrecognised private key was shown as an unencrypted one.
func TestList_KeysWithoutUsablePrivateFile(t *testing.T) {
	home := t.TempDir()
	orig := osUserHomeDir
	osUserHomeDir = func() (string, error) { return home, nil }
	t.Cleanup(func() { osUserHomeDir = orig })

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pub := func(name string) {
		k, err := keys.GenerateKeys(t.TempDir(), keys.GenerateOptions{
			Algorithm: keys.AlgorithmEd25519, Filename: name, AllowEmptyPassphrase: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(k.PublicKeyPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sshDir, name+".pub"), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pub("id_orphan")
	pub("id_junk")
	if err := os.WriteFile(filepath.Join(sshDir, "id_junk"), []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := run(t, "list", "--json")
	if code != 0 {
		t.Fatalf("exit = %d (stderr: %s)", code, stderr)
	}
	var infos []keyInfo
	if err := json.Unmarshal([]byte(stdout), &infos); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		filepath.Join(sshDir, "id_junk"):       true,
		filepath.Join(sshDir, "id_orphan.pub"): true,
	}
	for _, info := range infos {
		if !want[info.Path] {
			t.Errorf("unexpected path %q", info.Path)
		}
		if got := info.Unparsed; got != (filepath.Base(info.Path) == "id_junk") {
			t.Errorf("%s: unparsed = %v in list --json", info.Path, got)
		}
		delete(want, info.Path)
	}
	if len(want) > 0 {
		t.Errorf("paths missing from list --json: %v", want)
	}

	_, stdout, _ = run(t, "list")
	for _, line := range strings.Split(stdout, "\n") {
		if strings.Contains(line, "id_junk") && !strings.Contains(line, "unparsed") {
			t.Errorf("unrecognised private key not labelled unparsed: %q", line)
		}
	}
}

// A key comment is free text from a .pub file. Printed raw, an ESC sequence in it
// would drive the terminal (OSC 52 rewrites the clipboard), so list must strip it.
func TestList_StripsControlCharsFromComment(t *testing.T) {
	home := t.TempDir()
	orig := osUserHomeDir
	osUserHomeDir = func() (string, error) { return home, nil }
	t.Cleanup(func() { osUserHomeDir = orig })

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	k, err := keys.GenerateKeys(t.TempDir(), keys.GenerateOptions{
		Algorithm: keys.AlgorithmEd25519, Filename: "id_x", AllowEmptyPassphrase: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(k.PublicKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	hostile := strings.TrimSpace(string(pub)) + " evil\x1b]52;c;cm0gLXJmIH4=\x07\u009b2J\n"
	if err := os.WriteFile(filepath.Join(sshDir, "id_x.pub"), []byte(hostile), 0o644); err != nil {
		t.Fatal(err)
	}

	_, stdout, _ := run(t, "list")
	if strings.IndexByte(stdout, 0x1b) >= 0 || strings.IndexByte(stdout, 0x07) >= 0 || strings.IndexByte(stdout, 0x9b) >= 0 {
		t.Fatalf("list printed control characters: %q", stdout)
	}
	if !strings.Contains(stdout, "evil]52;c;cm0gLXJmIH4=2J") {
		t.Errorf("printable part of the comment should survive: %q", stdout)
	}
}

func TestDisplaySafe(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain comment", "plain comment"},
		{"tab\there", "tab here"},
		{"esc\x1b[31mred", "esc[31mred"},
		{"bel\x07 del\x7f c1\u009b", "bel del c1"},
		{"ünïcode ok", "ünïcode ok"},
	}
	for _, tt := range tests {
		if got := displaySafe(tt.in); got != tt.want {
			t.Errorf("displaySafe(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// An unknown bit size reads as "-", as in the TUI, not as a key of 0 bits.
func TestWriteKeysText_UnknownBits(t *testing.T) {
	var out bytes.Buffer
	writeKeysText(&out, []keyInfo{{Path: "/h/.ssh/id_broken", Unparsed: true}})
	if got := out.String(); strings.Contains(got, " 0 ") || !strings.Contains(got, "-  unparsed") {
		t.Errorf("got %q, want a dash for the bit size", got)
	}
}

func TestWriteKeysText_AlignsColumns(t *testing.T) {
	var out bytes.Buffer
	writeKeysText(&out, []keyInfo{
		{Path: "/h/.ssh/id_ecdsa", Algorithm: "ecdsa-sha2-nistp256", BitSize: 256, Comment: "a"},
		{Path: "/h/.ssh/a_much_longer_key_name_than_the_other", Algorithm: "ssh-ed25519", BitSize: 256, Comment: "b"},
	})
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2:\n%s", len(lines), out.String())
	}
	for _, col := range []string{" 256  ", "no-pass"} {
		if a, b := strings.Index(lines[0], col), strings.Index(lines[1], col); a != b || a < 0 {
			t.Errorf("column %q starts at %d and %d, want the same offset:\n%s", col, a, b, out.String())
		}
	}
}

// A finding about a config line is written path:line, and a host pattern in its
// message cannot drive the terminal.
func TestWriteAuditText_ConfigFinding(t *testing.T) {
	var out bytes.Buffer
	writeAuditText(&out, audit.AuditReport{Results: []audit.AuditResult{{
		KeyPath: "/h/.ssh/config", Line: 14, Severity: audit.Warning, Category: audit.CategoryConfig,
		Message: "ForwardAgent is enabled for Host \x1b]0;x\x07web",
	}}})
	if want := "/h/.ssh/config:14: ForwardAgent is enabled for Host ]0;xweb\n"; !strings.Contains(out.String(), want) {
		t.Errorf("output lacks %q:\n%q", want, out.String())
	}
}

func TestWriteAgentList_AlignsAndMarks(t *testing.T) {
	var out bytes.Buffer
	writeAgentList(&out, []keys.Key{
		{PrivateKeyPath: "/h/.ssh/id_a", Fingerprint: "SHA256:aaa"},
		{PrivateKeyPath: "/h/.ssh/a_much_longer_key_name", Fingerprint: "SHA256:bbb"},
		{UnparsedPrivatePath: "/h/.ssh/id_broken"},
	}, map[string]bool{"SHA256:bbb": true})
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d lines:\n%s", len(lines), out.String())
	}
	col := func(l string) int { return utf8.RuneCountInString(l[:strings.Index(l, "SHA256")]) }
	if a, b := col(lines[0]), col(lines[1]); a != b {
		t.Errorf("fingerprints start at %d and %d:\n%s", a, b, out.String())
	}
	if !strings.HasPrefix(lines[1], "✓ ") || strings.HasPrefix(lines[0], "✓") {
		t.Errorf("only the loaded key should be marked:\n%s", out.String())
	}
	if !strings.HasSuffix(lines[2], " -") {
		t.Errorf("a key without a fingerprint should show a dash: %q", lines[2])
	}
}
