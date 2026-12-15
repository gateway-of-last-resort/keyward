package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// contentWidth is the standard render width for all screens.
const contentWidth = 120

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
	dimStyle           lipgloss.Style
	labelStyle         lipgloss.Style
	okStyle            lipgloss.Style
	selectedRowStyle   lipgloss.Style
	selAccentStyle     lipgloss.Style // the bar in the selected row's left gutter
	sectionHeaderStyle lipgloss.Style
	warnMsgStyle       lipgloss.Style
	formErrorStyle     lipgloss.Style
	savedStyle         lipgloss.Style

	severityStyle map[audit.Severity]lipgloss.Style
	severityBadge map[audit.Severity]lipgloss.Style
	// okBadgeStyle is the "no issues" pill; it mirrors severityBadge so the
	// Status column reads as a consistent row of badges.
	okBadgeStyle lipgloss.Style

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
	formLabelStyle   lipgloss.Style
	toggleOnStyle    lipgloss.Style
	toggleOffStyle   lipgloss.Style
	focusedHighlight lipgloss.Style
	spinnerStyle     lipgloss.Style

	// key details
	detailLabelStyle     lipgloss.Style
	detailValueStyle     lipgloss.Style
	tagSelectedStyle     lipgloss.Style
	tagCursorStyle       lipgloss.Style
	tagActiveCursorStyle lipgloss.Style
	editSectionStyle     lipgloss.Style
	notePromptStyle      lipgloss.Style
	notePromptDimStyle   lipgloss.Style
	welcomeStyle         lipgloss.Style

	// config editor
	paneHeaderStyle lipgloss.Style
	// paneHeaderDimStyle keeps the underline on the unfocused pane so both
	// headers always carry their rule.
	paneHeaderDimStyle lipgloss.Style
	activeBlockStyle   lipgloss.Style
	// nameStyle is the bright default for host names and parameter values.
	nameStyle        lipgloss.Style
	activeParamStyle lipgloss.Style
	// editingParamStyle marks the key while its value is being edited in place:
	// accent text, no fill (the accent bar carries the selection).
	editingParamStyle lipgloss.Style
	// commentedStyle tones commented-out config lines down without hiding them.
	commentedStyle lipgloss.Style
	paramKeyStyle  lipgloss.Style
	unsavedStyle   lipgloss.Style

	// known hosts
	khMarkerStyle map[string]lipgloss.Style
)

func buildStyles() {
	plain := lipgloss.NewStyle
	dimStyle = plain().Foreground(th.Faint)
	labelStyle = plain().Foreground(th.Label).Bold(true)
	okStyle = plain().Foreground(th.Success)
	selectedRowStyle = plain().Background(th.SelBg).Foreground(th.Accent).Bold(true)
	selAccentStyle = plain().Foreground(th.Accent).Bold(true)
	sectionHeaderStyle = plain().Bold(true).Foreground(th.Label).PaddingLeft(3).
		BorderStyle(lipgloss.NormalBorder()).BorderBottom(true).BorderForeground(th.Border)
	warnMsgStyle = plain().Foreground(th.Warning).Bold(true)
	formErrorStyle = plain().Foreground(th.Danger).Bold(true)
	savedStyle = plain().Foreground(th.Success).Bold(true)

	severityStyle = map[audit.Severity]lipgloss.Style{
		audit.Critical: plain().Foreground(th.Danger).Bold(true),
		audit.Warning:  plain().Foreground(th.Warning),
		audit.Info:     plain().Foreground(th.Info),
	}
	severityBadge = map[audit.Severity]lipgloss.Style{
		audit.Critical: plain().Background(th.CriticalBg).Foreground(th.Danger).Bold(true).Padding(0, 1),
		audit.Warning:  plain().Background(th.WarningBg).Foreground(th.Warning).Padding(0, 1),
		audit.Info:     plain().Background(th.InfoBg).Foreground(th.Info).Padding(0, 1),
	}
	okBadgeStyle = plain().Background(th.OKBg).Foreground(th.Success).Padding(0, 1)

	frameStyle = plain().Border(lipgloss.RoundedBorder()).BorderForeground(th.Border)
	titleAppStyle = plain().Bold(true).Foreground(th.Text)
	titleRightStyle = plain().Foreground(th.Faint)
	titleSepStyle = plain().Foreground(th.Border)
	tabActiveStyle = plain().Bold(true).Foreground(th.Accent).
		BorderStyle(lipgloss.NormalBorder()).BorderBottom(true).BorderForeground(th.Accent).Padding(0, 1)
	tabInactiveStyle = plain().Foreground(th.Faint).Padding(0, 1)
	statusSepStyle = plain().Foreground(th.Border)
	statusBarStyle = plain().Foreground(th.Faint)
	errorBarStyle = plain().Foreground(th.Danger).Bold(true)
	statusStyle = map[statusLevel]lipgloss.Style{
		statusError:   errorBarStyle,
		statusNotice:  warnMsgStyle,
		statusSuccess: savedStyle,
	}

	formLabelStyle = plain().Foreground(th.Label).Bold(true).Width(20)
	toggleOnStyle = plain().Foreground(th.Success).Bold(true)
	toggleOffStyle = plain().Foreground(th.Faint)
	focusedHighlight = plain().Background(th.SelBg).Foreground(th.Accent).Bold(true).Padding(0, 1)
	spinnerStyle = plain().Foreground(th.Accent)

	detailLabelStyle = plain().Foreground(th.Label).Bold(true).Width(18)
	detailValueStyle = plain().Foreground(th.Text)
	tagSelectedStyle = plain().Foreground(th.Accent).Bold(true)
	tagCursorStyle = plain().Background(th.SelBg).Foreground(th.Text).Bold(true).Padding(0, 1)
	tagActiveCursorStyle = plain().Background(th.SelBg).Foreground(th.Accent).Bold(true).Padding(0, 1)
	editSectionStyle = plain().Foreground(th.Label).Bold(true)
	notePromptStyle = plain().Foreground(th.Accent)
	notePromptDimStyle = plain().Foreground(th.Faint)
	welcomeStyle = plain().Bold(true).Foreground(th.Accent).Padding(1, 0)

	paneHeaderStyle = plain().Bold(true).Foreground(th.Text).
		BorderStyle(lipgloss.NormalBorder()).BorderBottom(true).BorderForeground(th.Border)
	paneHeaderDimStyle = plain().Foreground(th.Faint).
		BorderStyle(lipgloss.NormalBorder()).BorderBottom(true).BorderForeground(th.Border)
	activeBlockStyle = plain().Background(th.SelBg).Foreground(th.Accent).Bold(true)
	nameStyle = plain().Foreground(th.Text)
	activeParamStyle = plain().Background(th.SelBg).Foreground(th.Text)
	editingParamStyle = plain().Foreground(th.Accent)
	commentedStyle = plain().Foreground(th.Comment)
	paramKeyStyle = plain().Foreground(th.Label)
	unsavedStyle = plain().Foreground(th.Warning).Bold(true)

	khMarkerStyle = map[string]lipgloss.Style{
		"revoked":        plain().Foreground(th.Danger).Bold(true),
		"cert-authority": plain().Foreground(th.Info).Bold(true),
	}
}

// badgeTextWidth is the padded rune width shared by every status badge so the
// pills line up in a column ("✗ CRITICAL" is the widest at 10).
const badgeTextWidth = 10

// padBadgeLabel right-pads label with spaces to badgeTextWidth runes.
func padBadgeLabel(label string) string {
	if runes := []rune(label); len(runes) < badgeTextWidth {
		return label + strings.Repeat(" ", badgeTextWidth-len(runes))
	}
	return label
}

// selectedRow renders body as the highlighted row of a list: an accent bar
// in the left gutter followed by body on the selection background. body must not
// include the leading two-space gutter that unselected rows carry ("  " + body);
// selectedRow supplies an equal-width gutter so columns stay aligned.
func selectedRow(body string) string {
	return selAccentStyle.Render("▎") + selectedRowStyle.Render(" "+body)
}

// rowGutter returns the two-column left gutter for a form/menu row: an accent
// bar when focused, two spaces otherwise, so focused and unfocused rows keep the
// same content column.
func rowGutter(focused bool) string {
	if focused {
		return selAccentStyle.Render("▎") + " "
	}
	return "  "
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
