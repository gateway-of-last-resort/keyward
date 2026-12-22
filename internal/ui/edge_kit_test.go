package ui

// The kit's text helpers and input drawing against every kind of grapheme: one
// and two cells wide, several code points to a cell, none at all.

import (
	"math/rand/v2"
	"strings"
	"testing"
	"unicode"

	"github.com/charmbracelet/bubbles/textinput"

	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

var edgeGraphemes = []struct{ name, g string }{
	{"latin", "a"},
	{"cjk", "中"},
	{"combining", "é"},
	{"emoji", "🔑"},
	{"emoji with selector", "❤️"},
	{"keycap", "1️⃣"},
	{"joined family", "👨‍👩‍👧"},
	{"flag", "🇺🇦"},
	{"skin tone", "👍🏽"},
	{"zero width space", "a\u200b"},
	{"fullwidth", "Ａ"},
	{"halfwidth kana", "ｱ"},
	{"hangul jamo", "가"},
}

// edgeKitProblems is what the helpers do wrong with s at width n.
func edgeKitProblems(s string, n int) []string {
	var bad []string
	over := func(name, out string) {
		if kit.Width(out) > n {
			bad = append(bad, name+" is too wide")
		}
	}
	over("FitRight", kit.FitRight(s, n))
	over("FitLeft", kit.FitLeft(s, n))
	over("FitMiddle", kit.FitMiddle(s, n))
	if kit.Width(kit.Pad(s, n)) != n {
		bad = append(bad, "Pad is not the width asked")
	}
	lines := kit.Wrap(s, n)
	for _, l := range lines {
		over("Wrap", l)
	}
	if edgeSqueeze(strings.Join(lines, "")) != edgeSqueeze(s) {
		bad = append(bad, "Wrap loses or changes text")
	}
	if n >= 10 {
		over("Section", kit.Section(s, n))
	}
	return bad
}

// edgeInputProblems moves the cursor about a field w cells wide holding s.
func edgeInputProblems(s string, w int, password bool) []string {
	var bad []string
	in := textinput.New()
	in.Prompt = ""
	if password {
		in.EchoMode = textinput.EchoPassword
		in.EchoCharacter = '•'
	}
	in.SetValue(s)
	in.Focus()
	off := 0
	n := len([]rune(in.Value()))
	for _, pos := range []int{n, n - 1, n / 2, 1, 0, n / 3, n} {
		if pos < 0 {
			continue
		}
		in.SetCursor(pos)
		off = kit.InputOffset(off, in.Position(), n, w)
		out := stripANSI(kit.InputView(in, off, w))
		if kit.Width(out) > w {
			bad = append(bad, "InputView is wider than the field")
		}
		if password && strings.Trim(out, "• …") != "" {
			bad = append(bad, "InputView shows a secret")
		}
		// A rune of a longer cluster is not shown on its own.
		if !password && pos < n && kit.Width(s) == n {
			if r := []rune(in.Value())[pos]; unicode.IsGraphic(r) && !strings.ContainsRune(out, r) {
				bad = append(bad, "InputView does not show the rune under the cursor")
			}
		}
	}
	return bad
}

func TestEdge_KitWithEveryGrapheme(t *testing.T) {
	for _, g := range edgeGraphemes {
		s := strings.Repeat(g.g, 30)
		spaced := strings.Repeat(g.g+g.g+g.g+" ", 10)
		seen := map[string]bool{}
		// No field is narrower than 8 cells.
		for n := 8; n <= 45; n++ {
			probs := append(edgeKitProblems(s, n), edgeKitProblems(spaced, n)...)
			for _, password := range []bool{false, true} {
				probs = append(probs, edgeInputProblems(s, n, password)...)
				probs = append(probs, edgeInputProblems(g.g+g.g, n, password)...)
			}
			for _, p := range probs {
				if !seen[p] {
					seen[p] = true
					t.Errorf("%s at width %d: %s", g.name, n, p)
				}
			}
		}
	}
}

func TestEdge_KitWithMixedText(t *testing.T) {
	pieces := []string{"a", "b", " ", " ", "/", "-", ".", "中", "文", "🔑", "Ａ", "ｱ", "é", "❤️", "🇺🇦", "\n"}
	rng := rand.New(rand.NewPCG(1, 2))
	seen := map[string]bool{}
	for range 1500 {
		var sb strings.Builder
		for range rng.IntN(60) {
			sb.WriteString(pieces[rng.IntN(len(pieces))])
		}
		s, n := sb.String(), 8+rng.IntN(36)
		probs := edgeKitProblems(strings.ReplaceAll(s, "\n", " "), n)
		if edgeSqueeze(strings.Join(kit.Wrap(s, n), "")) != edgeSqueeze(s) {
			probs = append(probs, "Wrap loses text with newlines")
		}
		one := strings.ReplaceAll(s, "\n", "")
		probs = append(probs, edgeInputProblems(one, n, false)...)
		probs = append(probs, edgeInputProblems(one, n, true)...)
		for _, p := range probs {
			if !seen[p] {
				seen[p] = true
				t.Errorf("%s: %q at width %d", p, s, n)
			}
		}
	}
}
