package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// ── Theme ────────────────────────────────────────────────────────────────────

// th is the theme in use, kept in step with the kit's by applyTheme.
var th kit.Theme

func init() { applyTheme(kit.Current()) }

// applyTheme makes t the theme in use and rebuilds the kit's styles and these.
func applyTheme(t kit.Theme) {
	kit.SetTheme(t)
	th = t
	buildStyles()
}

// ── Styles ───────────────────────────────────────────────────────────────────

// Every style lives here and is rebuilt from th by buildStyles, so switching
// the theme restyles every screen. A screen file holds no style of its own.
var (
	dimStyle     lipgloss.Style
	warnMsgStyle lipgloss.Style
	savedStyle   lipgloss.Style

	// frame, title bar and hints bar
	frameStyle       lipgloss.Style
	titleAppStyle    lipgloss.Style
	titleRightStyle  lipgloss.Style
	titleSepStyle    lipgloss.Style
	tabActiveStyle   lipgloss.Style
	tabInactiveStyle lipgloss.Style
	statusSepStyle   lipgloss.Style
	statusBarStyle   lipgloss.Style
	errorBarStyle    lipgloss.Style
	statusStyle      map[statusLevel]lipgloss.Style

	// forms
	spinnerStyle lipgloss.Style

	// key details
	detailValueStyle lipgloss.Style

	// config editor
	// nameStyle is the bright default for host names and parameter values.
	nameStyle lipgloss.Style
	// editingParamStyle marks the key while its value is being edited in place:
	// accent text, no fill (the accent bar carries the selection).
	editingParamStyle lipgloss.Style
	// commentedStyle tones commented-out config lines down without hiding them.
	commentedStyle lipgloss.Style
	paramKeyStyle  lipgloss.Style

	// audit grade letter, A in the success colour down to F in danger
	gradeStyles map[audit.Grade]lipgloss.Style
)

// gradeStyle is how the audit grade letter g is drawn.
func gradeStyle(g audit.Grade) lipgloss.Style {
	if s, ok := gradeStyles[g]; ok {
		return s
	}
	return gradeStyles[audit.GradeF]
}

func buildStyles() {
	plain := lipgloss.NewStyle
	dimStyle = plain().Foreground(th.Faint)
	warnMsgStyle = plain().Foreground(th.Warning).Bold(true)
	savedStyle = plain().Foreground(th.Success).Bold(true)

	frameStyle = plain().Border(lipgloss.RoundedBorder()).BorderForeground(th.Border)
	titleAppStyle = plain().Bold(true).Foreground(th.Text)
	titleRightStyle = plain().Foreground(th.Faint)
	titleSepStyle = plain().Foreground(th.Border)
	tabActiveStyle = plain().Bold(true).Foreground(th.Accent).Background(th.SelBg).Padding(0, 1)
	tabInactiveStyle = plain().Foreground(th.Faint).Padding(0, 1)
	statusSepStyle = plain().Foreground(th.Border)
	statusBarStyle = plain().Foreground(th.Faint)
	errorBarStyle = plain().Foreground(th.Danger).Bold(true)
	statusStyle = map[statusLevel]lipgloss.Style{
		statusError:   errorBarStyle,
		statusNotice:  warnMsgStyle,
		statusSuccess: savedStyle,
	}

	spinnerStyle = plain().Foreground(th.Accent)

	detailValueStyle = plain().Foreground(th.Text)

	nameStyle = plain().Foreground(th.Text)
	editingParamStyle = plain().Foreground(th.Accent)
	commentedStyle = plain().Foreground(th.Comment)
	paramKeyStyle = plain().Foreground(th.Label)

	gradeStyles = map[audit.Grade]lipgloss.Style{
		audit.GradeA: plain().Bold(true).Foreground(th.Success),
		audit.GradeB: plain().Bold(true).Foreground(th.Info),
		audit.GradeC: plain().Bold(true).Foreground(th.Warning),
		audit.GradeD: plain().Bold(true).Foreground(th.Caution),
		audit.GradeF: plain().Bold(true).Foreground(th.Danger),
	}
}

// ── Score bar ─────────────────────────────────────────────────────────────────

// ScoreBar renders a progress bar of the given character width, the filled
// part a smooth gradient through the theme's score colours.
func ScoreBar(score, width int) string {
	if width <= 0 {
		return ""
	}
	if score > 100 {
		score = 100
	}
	filled := score * width / 100

	r1, g1, b1 := hexRGB(th.ScoreLow)
	r2, g2, b2 := hexRGB(th.ScoreMid)
	r3, g3, b3 := hexRGB(th.ScoreHigh)

	var bar strings.Builder
	for i := 0; i < filled; i++ {
		t := 0.0
		if filled > 1 {
			t = float64(i) / float64(filled-1)
		}
		var col lipgloss.Color
		if t <= 0.5 {
			col = lerpColor(r1, g1, b1, r2, g2, b2, t*2)
		} else {
			col = lerpColor(r2, g2, b2, r3, g3, b3, (t-0.5)*2)
		}
		bar.WriteString(lipgloss.NewStyle().Foreground(col).Render("█"))
	}
	bar.WriteString(lipgloss.NewStyle().Foreground(th.Border).Render(strings.Repeat("░", width-filled)))
	return bar.String()
}

// hexRGB parses a "#RRGGBB" lipgloss.Color into r, g, b components.
func hexRGB(c lipgloss.Color) (r, g, b int) {
	_, _ = fmt.Sscanf(strings.TrimPrefix(string(c), "#"), "%02x%02x%02x", &r, &g, &b)
	return
}

// lerpColor linearly interpolates between two RGB colours at position t ∈ [0,1].
func lerpColor(r1, g1, b1, r2, g2, b2 int, t float64) lipgloss.Color {
	lerp := func(a, b int) int { return a + int(float64(b-a)*t+0.5) }
	return lipgloss.Color(fmt.Sprintf("#%02X%02X%02X", lerp(r1, r2), lerp(g1, g2), lerp(b1, b2)))
}

// scrollOffset returns the first row of a rows-high window over total items that
// keeps cursor visible. The window moves only when the cursor crosses its top or
// bottom edge, so moving back up a long list walks the cursor up the screen
// instead of scrolling with it pinned to the bottom row.
func scrollOffset(offset, cursor, rows, total int) int {
	rows = max(rows, 1)
	if cursor < offset {
		offset = cursor
	}
	if cursor >= offset+rows {
		offset = cursor - rows + 1
	}
	return max(0, min(offset, total-rows))
}
