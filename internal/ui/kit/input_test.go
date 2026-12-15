package kit

import (
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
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
