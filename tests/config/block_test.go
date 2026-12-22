package config_test

import (
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

// makeBlock returns a parsed Block from a raw Host snippet.
func makeBlock(t *testing.T, raw string) config.Block {
	t.Helper()
	c := config.ParseBytes("fake", []byte(raw))
	if len(c.Blocks) == 0 {
		t.Fatalf("makeBlock: no blocks parsed from:\n%s", raw)
	}
	return c.Blocks[0]
}

// ── GetParam ─────────────────────────────────────────────────────────────────

func TestGetParam_Found(t *testing.T) {
	b := makeBlock(t, "Host srv\n    Port 2222\n    User deploy\n")

	vals, ok := config.GetParam(&b, "Port")
	if !ok {
		t.Fatal("GetParam: expected ok=true, got false")
	}
	if len(vals) != 1 || vals[0] != "2222" {
		t.Errorf("GetParam(Port) = %v, want [2222]", vals)
	}
}

// TestGetParam_CaseInsensitive verifies that SSH config keys are case-insensitive.
func TestGetParam_CaseInsensitive(t *testing.T) {
	b := makeBlock(t, "Host srv\n    hostname example.com\n")

	vals, ok := config.GetParam(&b, "HostName")
	if !ok || vals[0] != "example.com" {
		t.Errorf("GetParam case-insensitive: ok=%v vals=%v", ok, vals)
	}
}

func TestGetParam_NotFound(t *testing.T) {
	b := makeBlock(t, "Host srv\n    User alice\n")

	_, ok := config.GetParam(&b, "Port")
	if ok {
		t.Error("GetParam: expected ok=false for missing key, got true")
	}
}

// TestGetParam_MultiValue verifies that repeated parameters (e.g. IdentityFile)
// return all values in order.
func TestGetParam_MultiValue(t *testing.T) {
	raw := "Host multi\n    IdentityFile ~/.ssh/id_ed25519\n    IdentityFile ~/.ssh/id_rsa\n"
	b := makeBlock(t, raw)

	vals, ok := config.GetParam(&b, "IdentityFile")
	if !ok {
		t.Fatal("GetParam(IdentityFile): expected ok=true")
	}
	if len(vals) != 2 {
		t.Fatalf("want 2 IdentityFile values, got %d: %v", len(vals), vals)
	}
}

// ── GetParamWithLine ─────────────────────────────────────────────────────────

func TestGetParamWithLine_ReturnsLineNumbers(t *testing.T) {
	b := makeBlock(t, "Host srv\n    Port 22\n    User admin\n")

	results, ok := config.GetParamWithLine(&b, "Port")
	if !ok || len(results) == 0 {
		t.Fatal("GetParamWithLine(Port): not found")
	}
	if results[0].Line == 0 {
		t.Error("LineNum should be non-zero")
	}
}

// ── AddParam ─────────────────────────────────────────────────────────────────

func TestAddParam_AppendsNew(t *testing.T) {
	b := makeBlock(t, "Host srv\n    User alice\n")

	config.AddParam(&b, "IdentityFile", "~/.ssh/id_ed25519")

	vals, ok := config.GetParam(&b, "IdentityFile")
	if !ok || vals[0] != "~/.ssh/id_ed25519" {
		t.Errorf("AddParam: IdentityFile = %v ok=%v", vals, ok)
	}
}

func TestAddParam_AllowsDuplicateKeys(t *testing.T) {
	b := makeBlock(t, "Host srv\n    IdentityFile ~/.ssh/a\n")

	config.AddParam(&b, "IdentityFile", "~/.ssh/b")

	vals, _ := config.GetParam(&b, "IdentityFile")
	if len(vals) != 2 {
		t.Errorf("AddParam: expected 2 IdentityFile values, got %d", len(vals))
	}
}

// ── RenameHost ───────────────────────────────────────────────────────────────

func TestRenameHost_UpdatesPatternAndToken(t *testing.T) {
	b := makeBlock(t, "Host oldname\n    User alice\n")

	config.RenameHost(&b, "newname")

	if b.Pattern != "newname" {
		t.Errorf("Block.Pattern = %q, want newname", b.Pattern)
	}

	// The HOST token Raw must be cleared so the writer rebuilds it.
	for _, tok := range b.Tokens {
		if tok.Type == config.HOST {
			if tok.Raw != "" {
				t.Errorf("HOST token Raw = %q after rename; want empty so writer rebuilds it", tok.Raw)
			}
			if tok.Value != "newname" {
				t.Errorf("HOST token Value = %q, want newname", tok.Value)
			}
		}
	}
}

// ── ToggleAt ─────────────────────────────────────────────────────────────────

// tokenIndex returns the index of the first token of type typ in b, or -1.
func tokenIndex(b *config.Block, typ config.TokenType) int {
	for i, tok := range b.Tokens {
		if tok.Type == typ {
			return i
		}
	}
	return -1
}

func TestToggleAt_ParamToComment(t *testing.T) {
	raw := "Host srv\n    Port 22\n    User alice\n"
	c := config.ParseBytes("fake", []byte(raw))
	b := &c.Blocks[0]

	idx := -1
	for i, tok := range b.Tokens {
		if tok.Type == config.PARAM && tok.Key == "Port" {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatal("Port not found")
	}

	if !config.ToggleAt(b, idx) {
		t.Fatal("ToggleAt PARAM→COMMENT: expected true")
	}

	_, ok := config.GetParam(b, "Port")
	if ok {
		t.Error("Port still found as PARAM after toggle to COMMENT")
	}
}

func TestToggleAt_CommentToParam(t *testing.T) {
	raw := "Host srv\n    # Port 2222\n    User alice\n"
	c := config.ParseBytes("fake", []byte(raw))
	b := &c.Blocks[0]

	idx := tokenIndex(b, config.COMMENT)
	if idx < 0 {
		t.Fatal("no COMMENT token found in block")
	}

	if !config.ToggleAt(b, idx) {
		t.Fatal("ToggleAt COMMENT→PARAM: expected true")
	}

	vals, ok := config.GetParam(b, "Port")
	if !ok {
		t.Fatal("Port not found as PARAM after toggle from COMMENT")
	}
	if vals[0] != "2222" {
		t.Errorf("Port = %q after toggle, want 2222", vals[0])
	}
}

// TestToggleAt_InvalidComment_NoToggle verifies that an unparseable commented
// line is NOT toggled and returns false, with no data corruption.
func TestToggleAt_InvalidComment_NoToggle(t *testing.T) {
	raw := "Host srv\n    # this is a prose comment, not a param\n    User alice\n"
	c := config.ParseBytes("fake", []byte(raw))
	b := &c.Blocks[0]

	idx := tokenIndex(b, config.COMMENT)
	if idx < 0 {
		t.Fatal("no COMMENT token found")
	}

	if config.ToggleAt(b, idx) {
		t.Error("ToggleAt should return false for non-parseable comment, got true")
	}
}

func TestToggleAt_HostLine_ReturnsFalse(t *testing.T) {
	raw := "Host srv\n    User alice\n"
	c := config.ParseBytes("fake", []byte(raw))
	b := &c.Blocks[0]

	idx := tokenIndex(b, config.HOST)
	if idx < 0 {
		t.Fatal("no HOST token found")
	}

	if config.ToggleAt(b, idx) {
		t.Error("ToggleAt on HOST token should return false")
	}
}

// Uncommenting "# Host old" inside a block would write a real Host line there:
// on the next load it starts a new block and steals every line after it. Such
// comments must stay comments.
func TestToggleAt_RefusesBlockKeywords(t *testing.T) {
	for _, line := range []string{"# Host old", "#Match host x", "# host=lower"} {
		t.Run(line, func(t *testing.T) {
			c := config.ParseBytes("cfg", []byte("Host a\n    User x\n"+line+"\n    Port 22\n"))
			blk := &c.Blocks[0]
			idx := -1
			for i, tok := range blk.Tokens {
				if tok.Type == config.COMMENT {
					idx = i
				}
			}
			if idx < 0 {
				t.Fatal("comment token not found in block")
			}
			if config.ToggleAt(blk, idx) {
				t.Fatal("ToggleAt turned a block keyword into a parameter")
			}
			if blk.Tokens[idx].Type != config.COMMENT {
				t.Errorf("token type = %v, want COMMENT", blk.Tokens[idx].Type)
			}
		})
	}
}

// A line commented out with t keeps its indent in front of the mark, so it
// still reads as part of its block, and toggling it back restores the line.
func TestToggleAt_KeepsIndent(t *testing.T) {
	const raw = "Host a\n    Port 22\n"
	c := config.ParseBytes("cfg", []byte(raw))
	b := &c.Blocks[0]
	if !config.ToggleAt(b, 1) {
		t.Fatal("ToggleAt refused a parameter")
	}
	if got := string(config.Serialize(&c)); got != "Host a\n    # Port 22\n" {
		t.Errorf("commented out: %q", got)
	}
	if !config.ToggleAt(b, 1) {
		t.Fatal("ToggleAt refused to restore the parameter")
	}
	if got := string(config.Serialize(&c)); got != raw {
		t.Errorf("restored: %q, want %q", got, raw)
	}
}
