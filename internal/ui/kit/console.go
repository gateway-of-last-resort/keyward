package kit

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
)

// PortableClusters rewrites a drawn frame so it lines up both in a terminal
// that joins grapheme clusters and in one that measures rune by rune, as
// qterminal and tmux do. A cluster whose width differs between the two (an
// emoji ZWJ sequence, a skin tone, a variation selector) becomes its first
// rune padded to the cluster's width; accents and flags measure the same
// either way and stay.
func PortableClusters(s string) string { return rewrite(s, portableCluster) }

// ConsoleSafe rewrites a drawn frame for the classic Windows console, cell for
// cell, so the layout measured in grapheme clusters still holds there. A
// cluster of several runes becomes its first rune padded to the cluster's
// width (a flag becomes its two letters), a zero-width rune is dropped, and
// the selection bar and the warning sign become glyphs Consolas has.
func ConsoleSafe(s string) string { return rewrite(s, consoleCluster) }

func rewrite(s string, cluster func(c string, w int) string) string {
	var b strings.Builder
	b.Grow(len(s))
	var state byte
	for s != "" {
		seq, w, n, next := ansi.DecodeSequence(s, state, nil)
		b.WriteString(cluster(seq, w))
		s, state = s[n:], next
	}
	return b.String()
}

var consoleGlyph = map[rune]string{'▎': "▌", '⚠': "!"}

const regionalA = 0x1F1E6 // REGIONAL INDICATOR SYMBOL LETTER A

func isRegional(r rune) bool { return r >= regionalA && r < regionalA+26 }

// portableCluster is what a terminal that measures rune by rune gets in place
// of c, one grapheme cluster (or a control or escape sequence) w cells wide.
func portableCluster(c string, w int) string {
	r, size := utf8.DecodeRuneInString(c)
	if size == len(c) || r < 0x20 || r == 0x7f {
		return c
	}
	sum := 0
	for _, r := range c {
		sum += runeCells(r)
	}
	if sum == w {
		return c
	}
	return padCluster(string(r), w)
}

// runeCells is the cells a terminal that measures rune by rune gives r, as
// wcwidth does: none for a combining mark, a variation selector or a joiner.
func runeCells(r rune) int {
	if unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) {
		return 0
	}
	return ansi.StringWidthWc(string(r))
}

// consoleCluster is what the console draws in place of c, one grapheme cluster
// (or a control or escape sequence) w cells wide.
func consoleCluster(c string, w int) string {
	r, size := utf8.DecodeRuneInString(c)
	switch {
	case r < 0x20 || r == 0x7f:
		return c
	case size == len(c) && w == 0:
		return ""
	case size == len(c):
		if g, ok := consoleGlyph[r]; ok {
			return g
		}
		return c
	}
	runes := []rune(c)
	if len(runes) == 2 && isRegional(runes[0]) && isRegional(runes[1]) {
		return Pad(string([]rune{'A' + runes[0] - regionalA, 'A' + runes[1] - regionalA}), w)
	}
	return padCluster(consoleCluster(string(r), ansi.StringWidth(string(r))), w)
}

// padCluster stands base, a cluster's first rune, for the whole cluster w
// cells wide: padded with spaces, or "?"s when base itself measures
// differently by cluster and by rune.
func padCluster(base string, w int) string {
	r, _ := utf8.DecodeRuneInString(base)
	if bw := ansi.StringWidth(base); bw > 0 && bw <= w && runeCells(r) == bw {
		return base + strings.Repeat(" ", w-bw)
	}
	return strings.Repeat("?", w)
}
