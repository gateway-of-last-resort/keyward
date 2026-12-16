package kit

import (
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func TestInputView_ScrollsWithTheCursor(t *testing.T) {
	const w = 12
	value := "/Users/someone/Downloads/id_backup"
	ti := textinput.New()
	ti.Prompt = ""
	ti.Focus()
	ti.SetValue(value)
	ti.CursorEnd()
	off := 0
	press := func(k tea.KeyType, times int) string {
		for range times {
			ti, _ = ti.Update(tea.KeyMsg{Type: k})
			off = InputOffset(off, ti.Position(), len([]rune(ti.Value())), w)
		}
		got := InputView(ti, off, w)
		if lw := lipgloss.Width(got); lw > w {
			t.Fatalf("field is %d columns, window is %d: %q", lw, w, got)
		}
		return got
	}

	if got := press(tea.KeyEnd, 1); got != "…/id_backup " {
		t.Errorf("at the end: %q", got)
	}
	if got := press(tea.KeyLeft, 1); got != "…/id_backup " {
		t.Errorf("one left should keep the window: %q", got)
	}
	if got := press(tea.KeyLeft, 11); !strings.HasPrefix(got, "…") || !strings.HasSuffix(got, "…") {
		t.Errorf("in the middle both ends are cut: %q", got)
	}
	if got := press(tea.KeyHome, 1); got != "/Users/some…" {
		t.Errorf("at the start: %q", got)
	}
	if got := press(tea.KeyRight, 1); got != "/Users/some…" {
		t.Errorf("one right should keep the window: %q", got)
	}
}

func TestInputView_ShortValueIsUntouched(t *testing.T) {
	ti := textinput.New()
	ti.Prompt = ""
	ti.SetValue("short")
	if got, want := InputView(ti, 0, 20), ti.View(); got != want {
		t.Errorf("fieldView = %q, want %q", got, want)
	}
}

// A password longer than its window shows only the echo character, wherever
// the cursor is.
func TestInputView_PasswordStaysMasked(t *testing.T) {
	const secret = "correct-horse-battery-staple-0123456789"
	ti := textinput.New()
	ti.Prompt = ""
	ti.EchoMode = textinput.EchoPassword
	ti.EchoCharacter = '•'
	ti.Focus()
	ti.SetValue(secret)
	for _, w := range []int{8, 20, 39, 40} {
		for _, pos := range []int{0, 10, len(secret)} {
			ti.SetCursor(pos)
			off := InputOffset(0, ti.Position(), len(secret), w)
			got := InputView(ti, off, w)
			if plain := strings.Trim(stripStyle(got), "•… "); plain != "" {
				t.Errorf("w=%d pos=%d: %q shows %q", w, pos, got, plain)
			}
		}
	}
}

// Wide characters take two cells: the window never draws past w, and the
// cursor stays inside it.
func TestInputView_WideTextFits(t *testing.T) {
	value := strings.Repeat("密钥", 20) + "end"
	ti := textinput.New()
	ti.Prompt = ""
	ti.Focus()
	ti.SetValue(value)
	n := len([]rune(value))
	for _, w := range []int{5, 12, 30} {
		off := 0
		for pos := 0; pos <= n; pos++ {
			ti.SetCursor(pos)
			off = InputOffset(off, ti.Position(), n, w)
			if got := InputView(ti, off, w); lipgloss.Width(got) > w {
				t.Fatalf("w=%d pos=%d: %d cells: %q", w, pos, lipgloss.Width(got), got)
			}
		}
	}
}

func stripStyle(s string) string { return ansi.Strip(s) }

// A password of wide characters is one echo character per rune, short or
// long: textinput's own view would print two for each.
func TestInputView_WidePasswordStaysInside(t *testing.T) {
	for _, secret := range []string{"中", strings.Repeat("中", 10), strings.Repeat("🔑", 40)} {
		ti := textinput.New()
		ti.Prompt = ""
		ti.EchoMode = textinput.EchoPassword
		ti.EchoCharacter = '•'
		ti.Focus()
		ti.SetValue(secret)
		n := len([]rune(secret))
		for _, w := range []int{8, 30} {
			got := InputView(ti, InputOffset(0, ti.Position(), n, w), w)
			if lipgloss.Width(got) > w || strings.ContainsAny(stripStyle(got), "中🔑") {
				t.Errorf("%d runes in %d cells: %q (%d cells)", n, w, got, lipgloss.Width(got))
			}
		}
	}
}

// An emoji with a variation selector is two runes and two cells.
func TestInputView_ClustersFit(t *testing.T) {
	value := strings.Repeat("⚠️", 15) + "1️⃣"
	ti := textinput.New()
	ti.Prompt = ""
	ti.Focus()
	ti.SetValue(value)
	n := len([]rune(value))
	for _, w := range []int{6, 14, 31} {
		off := 0
		for pos := 0; pos <= n; pos++ {
			ti.SetCursor(pos)
			off = InputOffset(off, ti.Position(), n, w)
			if got := InputView(ti, off, w); lipgloss.Width(got) > w {
				t.Fatalf("w=%d pos=%d: %d cells: %q", w, pos, lipgloss.Width(got), got)
			}
		}
	}
}
