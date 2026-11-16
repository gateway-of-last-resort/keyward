package config_test

import (
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

// threeHostConfig returns a canonical Config with three Host blocks for editor tests.
func threeHostConfig(t *testing.T) config.Config {
	t.Helper()
	raw := `Host alpha
    HostName alpha.example.com
    User alice

Host beta
    HostName beta.example.com
    User bob

Host gamma
    HostName gamma.example.com
    User carol
`
	return config.ParseBytes("~/.ssh/config", []byte(raw))
}

// ── AddBlock ─────────────────────────────────────────────────────────────────

func TestAddBlock_AppendsBlock(t *testing.T) {
	c := threeHostConfig(t)
	before := len(c.Blocks)

	config.AddBlock(&c, "delta")

	if len(c.Blocks) != before+1 {
		t.Fatalf("want %d blocks after AddBlock, got %d", before+1, len(c.Blocks))
	}
	if c.Blocks[len(c.Blocks)-1].Pattern != "delta" {
		t.Errorf("new block Pattern = %q, want delta", c.Blocks[len(c.Blocks)-1].Pattern)
	}
}

func TestAddBlock_SetsModified(t *testing.T) {
	c := threeHostConfig(t)
	c.Modified = false

	config.AddBlock(&c, "newhost")

	if !c.Modified {
		t.Error("Config.Modified should be true after AddBlock")
	}
}

// ── RemoveBlock ───────────────────────────────────────────────────────────────

func TestRemoveBlock_Removes(t *testing.T) {
	c := threeHostConfig(t)

	removed := config.RemoveBlock(&c, 1)
	if !removed {
		t.Fatal("RemoveBlock(1): expected true, got false")
	}
	if findBlock(&c, "beta") != nil {
		t.Error("beta block still exists after RemoveBlock")
	}
	if len(c.Blocks) != 2 {
		t.Errorf("want 2 blocks after remove, got %d", len(c.Blocks))
	}
}

func TestRemoveBlock_ReturnsFalseOutOfRange(t *testing.T) {
	for _, idx := range []int{-1, 3, 99} {
		c := threeHostConfig(t)
		if config.RemoveBlock(&c, idx) {
			t.Errorf("RemoveBlock(%d): expected false, got true", idx)
		}
		if len(c.Blocks) != 3 || c.Modified {
			t.Errorf("RemoveBlock(%d) changed the config", idx)
		}
	}
}

// TestBlockOps_DuplicatePatterns verifies that blocks are addressed by index:
// with two identical "Host *" blocks, acting on the second never touches the first.
func TestBlockOps_DuplicatePatterns(t *testing.T) {
	const raw = "Host *\n    User top\n\nHost *\n    User bottom\n"
	tests := []struct {
		name  string
		op    func(c *config.Config) bool
		users []string
	}{
		{"remove second", func(c *config.Config) bool { return config.RemoveBlock(c, 1) }, []string{"top"}},
		{"remove first", func(c *config.Config) bool { return config.RemoveBlock(c, 0) }, []string{"bottom"}},
		{"move second up", func(c *config.Config) bool { return config.MoveBlock(c, 1, 0) }, []string{"bottom", "top"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := config.ParseBytes("cfg", []byte(raw))
			if !tt.op(&c) {
				t.Fatal("operation returned false")
			}
			var users []string
			for i := range c.Blocks {
				v, _ := config.GetParam(&c.Blocks[i], "User")
				users = append(users, v...)
			}
			if strings.Join(users, ",") != strings.Join(tt.users, ",") {
				t.Errorf("User values by block = %v, want %v", users, tt.users)
			}
		})
	}
}

// ── DuplicateBlock ───────────────────────────────────────────────────────────

func TestDuplicateBlock_CreatesIndependentCopy(t *testing.T) {
	c := threeHostConfig(t)

	ok := config.DuplicateBlock(&c, 0, "alpha-copy")
	if !ok {
		t.Fatal("DuplicateBlock: expected true, got false")
	}
	if got := c.Blocks[1].Pattern; got != "alpha-copy" {
		t.Errorf("block after the original = %q, want the copy", got)
	}

	orig := findBlock(&c, "alpha")
	copy_ := findBlock(&c, "alpha-copy")
	if orig == nil || copy_ == nil {
		t.Fatal("original or copy block not found after DuplicateBlock")
	}

	// Mutating the copy must not affect the original.
	setParam(copy_, "User", "mutated")

	origVals, _ := config.GetParam(orig, "User")
	if origVals[0] == "mutated" {
		t.Error("DuplicateBlock: mutating copy affected original (shallow-copy bug)")
	}
}

func TestDuplicateBlock_ReturnsFalseOutOfRange(t *testing.T) {
	c := threeHostConfig(t)

	ok := config.DuplicateBlock(&c, 3, "copy")
	if ok {
		t.Error("DuplicateBlock: expected false for out-of-range index, got true")
	}
}

// Duplicating a Match block must rewrite its header line too, or the copy keeps
// the old criteria on disk while Pattern claims the new ones.
func TestDuplicateBlock_RewritesMatchHeader(t *testing.T) {
	c := config.ParseBytes("cfg", []byte("Match host a\n    User x\n"))
	if !config.DuplicateBlock(&c, 0, "host b") {
		t.Fatal("DuplicateBlock returned false")
	}
	reparsed := config.ParseBytes("cfg", config.Serialize(&c))
	if len(reparsed.Blocks) != 2 {
		t.Fatalf("blocks after round trip = %d, want 2", len(reparsed.Blocks))
	}
	if got := reparsed.Blocks[1].Pattern; got != "host b" {
		t.Errorf("copy's header on disk = %q, want %q", got, "host b")
	}
	if !reparsed.Blocks[1].IsMatch {
		t.Error("copy is no longer a Match block")
	}
}

// ── MoveBlock ─────────────────────────────────────────────────────────────────

func TestMoveBlock_MovesToIndex(t *testing.T) {
	c := threeHostConfig(t)
	// Blocks: [alpha, beta, gamma]. Move gamma to index 0.
	ok := config.MoveBlock(&c, 2, 0)
	if !ok {
		t.Fatal("MoveBlock: expected true")
	}
	if c.Blocks[0].Pattern != "gamma" {
		t.Errorf("Blocks[0].Pattern = %q, want gamma", c.Blocks[0].Pattern)
	}
}

func TestMoveBlock_ClampsToBounds(t *testing.T) {
	c := threeHostConfig(t)

	// Index 999 should clamp to last position.
	ok := config.MoveBlock(&c, 0, 999)
	if !ok {
		t.Fatal("MoveBlock: expected true")
	}
	last := c.Blocks[len(c.Blocks)-1]
	if last.Pattern != "alpha" {
		t.Errorf("after clamped MoveBlock, last block = %q, want alpha", last.Pattern)
	}
}

// ── Search ───────────────────────────────────────────────────────────────────

func TestSearch_ByPattern(t *testing.T) {
	c := threeHostConfig(t)

	results := config.Search(&c, "alpha")
	if len(results) != 1 || results[0].Pattern != "alpha" {
		t.Errorf("Search(alpha) = %v blocks, want [alpha]", len(results))
	}
}

func TestSearch_ByHostName(t *testing.T) {
	c := threeHostConfig(t)

	results := config.Search(&c, "beta.example.com")
	if len(results) != 1 {
		t.Fatalf("Search by HostName: want 1 result, got %d", len(results))
	}
	if results[0].Pattern != "beta" {
		t.Errorf("Search by HostName: Pattern = %q, want beta", results[0].Pattern)
	}
}

func TestSearch_ByUser(t *testing.T) {
	c := threeHostConfig(t)

	results := config.Search(&c, "carol")
	if len(results) != 1 {
		t.Fatalf("Search by User: want 1 result, got %d", len(results))
	}
	if results[0].Pattern != "gamma" {
		t.Errorf("Search by User: Pattern = %q, want gamma", results[0].Pattern)
	}
}

func TestSearch_NoDuplicates(t *testing.T) {
	// A block that matches on BOTH pattern and HostName must appear once.
	raw := "Host example\n    HostName example.com\n"
	c := config.ParseBytes("fake", []byte(raw))

	results := config.Search(&c, "example")
	if len(results) != 1 {
		t.Errorf("Search: expected 1 result (no duplicates), got %d", len(results))
	}
}

func TestSearch_NoResults(t *testing.T) {
	c := threeHostConfig(t)

	results := config.Search(&c, "zzznomatch")
	if len(results) != 0 {
		t.Errorf("Search with no match: expected 0 results, got %d", len(results))
	}
}

// TestBlockPatterns_CaseSensitive verifies that "Foo" and "foo" are distinct blocks,
// so an edit to "foo" never silently targets "Foo".
func TestBlockPatterns_CaseSensitive(t *testing.T) {
	raw := "Host Foo\n    User upper\n\nHost foo\n    User lower\n"
	c := config.ParseBytes("cfg", []byte(raw))

	lower := findBlock(&c, "foo")
	if lower == nil {
		t.Fatal("block foo not found, want the lowercase block")
	}
	if vals, ok := config.GetParam(lower, "User"); !ok || vals[0] != "lower" {
		t.Errorf("block foo is the wrong block; User = %v", vals)
	}

	if !config.RemoveBlock(&c, 1) {
		t.Fatal("RemoveBlock(1) = false")
	}
	if findBlock(&c, "foo") != nil {
		t.Error("foo should be gone after removing its block")
	}
	if findBlock(&c, "Foo") == nil {
		t.Error("Foo must remain after removing foo")
	}
}
