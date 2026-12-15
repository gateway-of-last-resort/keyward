package config_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

// ── helpers ───────────────────────────────────────────────────────────────────

// hasError returns true if any ValidationResult has the given level and field.
func hasResult(results []config.ValidationResult, level config.ValidationLevel, field string) bool {
	for _, r := range results {
		if r.Level == level && r.Field == field {
			return true
		}
	}
	return false
}

// blockWithParam builds a one-host Config and returns a pointer to its block.
func blockWithParam(t *testing.T, params ...string) *config.Block {
	t.Helper()
	if len(params)%2 != 0 {
		t.Fatal("blockWithParam: params must be key-value pairs")
	}
	raw := "Host test\n"
	for i := 0; i < len(params); i += 2 {
		raw += "    " + params[i] + " " + params[i+1] + "\n"
	}
	c := config.ParseBytes("fake", []byte(raw))
	return &c.Blocks[0]
}

// ── ValidateBlock: Port ──────────────────────────────────────────────────────

func TestValidateBlock_Port_Valid(t *testing.T) {
	b := blockWithParam(t, "Port", "22")

	results := config.ValidateBlock(b)
	if hasResult(results, config.LevelError, "Port") {
		t.Error("valid Port 22 should not produce an error")
	}
}

func TestValidateBlock_Port_Zero(t *testing.T) {
	b := blockWithParam(t, "Port", "0")

	results := config.ValidateBlock(b)
	if !hasResult(results, config.LevelError, "Port") {
		t.Error("Port 0 should produce LevelError")
	}
}

func TestValidateBlock_Port_TooLarge(t *testing.T) {
	b := blockWithParam(t, "Port", "99999")

	results := config.ValidateBlock(b)
	if !hasResult(results, config.LevelError, "Port") {
		t.Error("Port 99999 should produce LevelError")
	}
}

func TestValidateBlock_Port_NotNumeric(t *testing.T) {
	b := blockWithParam(t, "Port", "ssh")

	results := config.ValidateBlock(b)
	if !hasResult(results, config.LevelError, "Port") {
		t.Error("non-numeric Port should produce LevelError")
	}
}

// ── ValidateBlock: IdentityFile ─────────────────────────────────────────────

func TestValidateBlock_IdentityFile_Missing(t *testing.T) {
	b := blockWithParam(t, "IdentityFile", "/nonexistent/path/id_ed25519")

	results := config.ValidateBlock(b)
	if !hasResult(results, config.LevelWarning, "IdentityFile") {
		t.Error("non-existent IdentityFile should produce LevelWarning")
	}
}

func TestValidateBlock_IdentityFile_WrongPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod semantics differ on Windows")
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, []byte("placeholder"), 0644); err != nil { // wrong perms
		t.Fatal(err)
	}

	b := blockWithParam(t, "IdentityFile", keyPath)

	results := config.ValidateBlock(b)
	if !hasResult(results, config.LevelWarning, "IdentityFile") {
		t.Error("IdentityFile with perms 0644 (not 0600) should produce LevelWarning")
	}
}

func TestValidateBlock_IdentityFile_CorrectPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod semantics differ on Windows")
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, []byte("placeholder"), 0600); err != nil {
		t.Fatal(err)
	}

	b := blockWithParam(t, "IdentityFile", keyPath)

	results := config.ValidateBlock(b)
	if hasResult(results, config.LevelWarning, "IdentityFile") {
		t.Error("IdentityFile with correct 0600 perms should not warn")
	}
}

// ── ValidateBlock: ForwardAgent ─────────────────────────────────────────────

func TestValidateBlock_ForwardAgent_Invalid(t *testing.T) {
	b := blockWithParam(t, "ForwardAgent", "maybe")

	results := config.ValidateBlock(b)
	if !hasResult(results, config.LevelWarning, "ForwardAgent") {
		t.Error("ForwardAgent=maybe should produce LevelWarning")
	}
}

func TestValidateBlock_ForwardAgent_Valid(t *testing.T) {
	for _, v := range []string{"yes", "no", "$SSH_AUTH_SOCK", "~/.ssh/agent.sock", "/run/agent.sock"} {
		b := blockWithParam(t, "ForwardAgent", v)
		results := config.ValidateBlock(b)
		if hasResult(results, config.LevelWarning, "ForwardAgent") {
			t.Errorf("ForwardAgent=%q should not produce a warning", v)
		}
	}
}

// ── ValidateBlock: StrictHostKeyChecking ────────────────────────────────────

func TestValidateBlock_StrictHostKeyChecking_Invalid(t *testing.T) {
	b := blockWithParam(t, "StrictHostKeyChecking", "maybe")

	results := config.ValidateBlock(b)
	if !hasResult(results, config.LevelWarning, "StrictHostKeyChecking") {
		t.Error("StrictHostKeyChecking=maybe should produce LevelWarning")
	}
}

func TestValidateBlock_StrictHostKeyChecking_Valid(t *testing.T) {
	for _, v := range []string{"yes", "no", "off", "ask", "accept-new"} {
		b := blockWithParam(t, "StrictHostKeyChecking", v)
		results := config.ValidateBlock(b)
		if hasResult(results, config.LevelWarning, "StrictHostKeyChecking") {
			t.Errorf("StrictHostKeyChecking=%q should not produce a warning", v)
		}
	}
}

// ── ValidateBlock: User ─────────────────────────────────────────────────────

func TestValidateBlock_User_Empty(t *testing.T) {
	b := blockWithParam(t, "User", "   ") // whitespace-only

	results := config.ValidateBlock(b)
	if !hasResult(results, config.LevelError, "User") {
		t.Error("empty/whitespace User should produce LevelError")
	}
}

// ── ValidateConfig: duplicates ───────────────────────────────────────────────

// Two blocks with one pattern are legal and common (settings split around
// other blocks), so the repeat itself is not reported; a value the earlier
// block already set is, since ssh never reads it.
func TestValidateConfig_DuplicateHost(t *testing.T) {
	raw := `Host dupe
    HostName first.example.com

Host *
    User me

Host dupe
    HostName second.example.com
    Port 2222

Host *
    ForwardAgent no
`
	c := config.ParseBytes("fake", []byte(raw))

	results := config.ValidateConfig(&c)
	if hasResult(results, config.LevelWarning, "Host") || hasResult(results, config.LevelError, "Host") {
		t.Error("a repeated pattern alone should not be reported")
	}
	var dead []string
	for _, r := range results {
		dead = append(dead, r.Field+": "+r.Message)
	}
	if len(results) != 1 || results[0].Field != "HostName" || !strings.Contains(results[0].Message, "in Host dupe above") {
		t.Errorf("want only the second HostName reported, got %q", dead)
	}
}

func TestValidateConfig_NoDuplicates_Clean(t *testing.T) {
	c := threeHostConfig(t) // alpha, beta, gamma; all unique

	results := config.ValidateConfig(&c)
	if hasResult(results, config.LevelError, "Host") {
		t.Error("unique Host patterns should not produce duplicate errors")
	}
}

// ── ValidateConfig: StrictHostKeyChecking in global / Host * ────────────────

// TestValidateConfig_StrictHostKeyChecking_Global_Error covers the security-
// critical case: StrictHostKeyChecking no in the global block or Host * is a
// critical misconfiguration that affects ALL hosts.
func TestValidateConfig_StrictHostKeyChecking_Global_Error(t *testing.T) {
	raw := `StrictHostKeyChecking no

Host myserver
    HostName example.com
`
	c := config.ParseBytes("fake", []byte(raw))

	results := config.ValidateConfig(&c)
	if !hasResult(results, config.LevelError, "StrictHostKeyChecking") {
		t.Error("StrictHostKeyChecking no in global block should produce LevelError")
	}
}

func TestValidateConfig_StrictHostKeyChecking_HostStar_Error(t *testing.T) {
	raw := `Host *
    StrictHostKeyChecking no
`
	c := config.ParseBytes("fake", []byte(raw))

	results := config.ValidateConfig(&c)
	if !hasResult(results, config.LevelError, "StrictHostKeyChecking") {
		t.Error("StrictHostKeyChecking no in Host * should produce LevelError")
	}
}

// ── ValidateConfig delegates to ValidateBlock ─────────────────────────────────

func TestValidateConfig_DelegatesBlockValidation(t *testing.T) {
	raw := `Host bad
    Port 99999
`
	c := config.ParseBytes("fake", []byte(raw))

	results := config.ValidateConfig(&c)
	if !hasResult(results, config.LevelError, "Port") {
		t.Error("ValidateConfig should delegate to ValidateBlock and surface Port error")
	}
}

// ssh takes the first value it obtains for a keyword. A value set for every
// host before a block makes the same keyword in that block dead, while the
// usual layout (specific hosts first, Host * defaults last) is fine.
func TestValidateConfig_ShadowedParams(t *testing.T) {
	shadowed := func(t *testing.T, raw, field string) bool {
		t.Helper()
		c := config.ParseBytes("fake", []byte(raw))
		for _, r := range config.ValidateConfig(&c) {
			if r.Field == field && strings.HasPrefix(r.Message, "has no effect") {
				return true
			}
		}
		return false
	}

	tests := []struct {
		name  string
		raw   string
		field string
		want  bool
	}{
		{"defaults in a trailing Host * are the normal layout",
			"Host a\n    User alice\n\nHost *\n    User bob\n", "User", false},
		{"Host * above a block shadows it",
			"Host *\n    User bob\n\nHost a\n    User alice\n", "User", true},
		{"a global value shadows every block",
			"Port 22\n\nHost a\n    Port 2222\n", "Port", true},
		{"IdentityFile accumulates instead of being shadowed",
			"Host *\n    IdentityFile ~/.ssh/a\n\nHost a\n    IdentityFile ~/.ssh/b\n", "IdentityFile", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shadowed(t, tt.raw, tt.field); got != tt.want {
				t.Errorf("shadowed = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestValidateBlock_ReportsTokenIndex(t *testing.T) {
	c := config.ParseBytes("fake", []byte("Host a\n    User alice\n    Port 99999\n"))
	results := config.ValidateBlock(&c.Blocks[0])
	if len(results) != 1 || results[0].TokenIdx != 2 {
		t.Fatalf("results = %+v, want one finding on token 2", results)
	}
}

func TestValidateBlock_TrailingComments(t *testing.T) {
	c := cfgBytes(t, "Host a # lab\n    Port 2222 # web\n    ForwardAgent yes # jump host\n    Compression no # slow link\n")
	if got := config.ValidateBlock(findBlock(&c, "a")); len(got) != 0 {
		for _, r := range got {
			t.Errorf("unexpected finding on line %d: %s %s", r.Line, r.Field, r.Message)
		}
	}
}

func TestValidateBlock_QuotesAndTrueFalse(t *testing.T) {
	c := cfgBytes(t, "Host a\n    Port \"22\"\n    ForwardAgent \"yes\"\n    StrictHostKeyChecking false\n"+
		"Host b\n    ForwardAgent true\n    StrictHostKeyChecking \"no\"\n")
	for _, p := range []string{"a", "b"} {
		for _, r := range config.ValidateBlock(findBlock(&c, p)) {
			t.Errorf("host %s: unexpected finding on line %d: %s %s", p, r.Line, r.Field, r.Message)
		}
	}
}

// Some flags take more words than yes and no; ssh accepts them, so the editor
// must too.
func TestValidateParamValue_FlagsWithMoreStates(t *testing.T) {
	for _, tt := range []struct {
		key, val string
		ok       bool
	}{
		{"CanonicalizeHostname", "always", true},
		{"CanonicalizeHostname", `"Always"`, true},
		{"PubkeyAuthentication", "unbound", true},
		{"PubkeyAuthentication", "host-bound", true},
		{"ForwardX11", "true", true},
		{"CanonicalizeHostname", "unbound", false},
		{"Compression", "always", false},
	} {
		if err := config.ValidateParamValue(tt.key, tt.val); (err == nil) != tt.ok {
			t.Errorf("%s %s: err %v, want ok=%v", tt.key, tt.val, err, tt.ok)
		}
	}
	err := config.ValidateParamValue("PubkeyAuthentication", "maybe")
	if err == nil || !strings.Contains(err.Error(), "yes, no, unbound or host-bound") {
		t.Errorf("error should list the accepted words, got %v", err)
	}
}

func TestValidateParamValue_QuotesAndTrueFalse(t *testing.T) {
	for _, tt := range [][2]string{
		{"Port", `"2222"`}, {"Compression", "true"}, {"BatchMode", `"false"`},
		{"ForwardAgent", "true"}, {"AddKeysToAgent", "false"}, {"AddKeysToAgent", `"yes"`},
	} {
		if err := config.ValidateParamValue(tt[0], tt[1]); err != nil {
			t.Errorf("%s %s: %v", tt[0], tt[1], err)
		}
	}
	if err := config.ValidateParamValue("AddKeysToAgent", `""`); err == nil {
		t.Error(`AddKeysToAgent "" was accepted`)
	}
}

func TestDisablesHostKeyChecking(t *testing.T) {
	for v, want := range map[string]bool{
		"no": true, "off": true, "false": true, `"no"`: true, "NO": true,
		"yes": false, "true": false, "ask": false, "accept-new": false,
	} {
		if got := config.DisablesHostKeyChecking(v); got != want {
			t.Errorf("DisablesHostKeyChecking(%q) = %v, want %v", v, got, want)
		}
	}
}
