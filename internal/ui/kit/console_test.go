package kit

import (
	"testing"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
)

func TestConsoleSafe(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"ascii", "id_ed25519  ed25519  256", "id_ed25519  ed25519  256"},
		{"styled", "\x1b[1;35mkey\x1b[0m │ x", "\x1b[1;35mkey\x1b[0m │ x"},
		{"single wide runes", "🔑 密钥 ＡＢ", "🔑 密钥 ＡＢ"},
		{"combining mark", "cafe\u0301 x", "cafe x"},
		{"zwj family", "x_\U0001F468\u200d\U0001F469\u200d\U0001F467|", "x_\U0001F468|"},
		{"flag", "\U0001F1E9\U0001F1EA|", "DE|"},
		{"variation selector", "\u2764\ufe0f|", "\u2764 |"},
		{"skin tone", "\U0001F44D\U0001F3FD|", "\U0001F44D|"},
		{"warning with emoji presentation", "\u26a0\ufe0f|", "! |"},
		{"lone combining mark", "\u0301x", "x"},
		{"zero width space", "a\u200bb", "ab"},
		{"selection bar", "\x1b[36m▎\x1b[0m row", "\x1b[36m▌\x1b[0m row"},
		{"warning badge", "⚠ WARNING", "! WARNING"},
		{"lines", "a\u0301\nb", "a\nb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ConsoleSafe(tc.in)
			if got != tc.want {
				t.Errorf("ConsoleSafe(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if w, cw := ansi.StringWidth(tc.in), ansi.StringWidth(got); w != cw {
				t.Errorf("width changed: %d cells, now %d", w, cw)
			}
			if c := multiRune(got); c != "" {
				t.Errorf("%q still holds %q", got, c)
			}
		})
	}
}

func TestPortableClusters(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"ascii", "id_ed25519  ed25519  256", "id_ed25519  ed25519  256"},
		{"styled", "\x1b[1;35mkey\x1b[0m │ ▎ ⚠", "\x1b[1;35mkey\x1b[0m │ ▎ ⚠"},
		{"single wide runes", "🔑 密钥 ＡＢ", "🔑 密钥 ＡＢ"},
		{"combining mark", "cafe\u0301 x", "cafe\u0301 x"},
		{"flag", "\U0001F1E9\U0001F1EA|", "\U0001F1E9\U0001F1EA|"},
		{"zwj family", "x_\U0001F468\u200d\U0001F469\u200d\U0001F467|", "x_\U0001F468|"},
		{"variation selector", "\u2764\ufe0f|", "\u2764 |"},
		{"skin tone", "\U0001F44D\U0001F3FD|", "\U0001F44D|"},
		{"conjunct", "\u0915\u094d\u0937|", "\u0915|"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := PortableClusters(tc.in)
			if got != tc.want {
				t.Errorf("PortableClusters(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if w, pw := ansi.StringWidth(tc.in), ansi.StringWidth(got); w != pw {
				t.Errorf("width changed: %d cells, now %d", w, pw)
			}
			if PortableClusters(got) != got {
				t.Errorf("%q is rewritten again", got)
			}
		})
	}
}

// multiRune returns the first cluster in s the console cannot draw as is: one
// of several runes, or a single rune that takes no cell.
func multiRune(s string) string {
	var state byte
	for s != "" {
		seq, w, n, next := ansi.DecodeSequence(s, state, nil)
		if r, size := utf8.DecodeRuneInString(seq); r >= 0x20 && r != 0x7f && (size != len(seq) || w == 0) {
			return seq
		}
		s, state = s[n:], next
	}
	return ""
}
