// Package kit holds the pieces every keyward screen is built from: the theme,
// list navigation, filters, tables, forms, section titles and the text helpers
// that keep every line inside the frame. A screen that uses them behaves like
// every other screen without having to repeat the rules; see the UI contract.
package kit

import "github.com/charmbracelet/lipgloss"

// Theme is the palette every style is built from. Its fields are roles, not
// hues, so a new theme is one more value in Themes and nothing else changes.
// Screens never name a colour: they use the kit's renderers, the styles the ui
// package builds from the theme, or Current()'s roles.
type Theme struct {
	Name string

	Text    lipgloss.Color // body text, host names, values
	Faint   lipgloss.Color // secondary text: hints, inactive tabs, placeholders
	Comment lipgloss.Color // commented-out config lines: dimmer than Text, readable
	Border  lipgloss.Color // frame, separators, the empty part of the score bar
	Label   lipgloss.Color // field labels and section titles
	Accent  lipgloss.Color // selection bar, active tab, focus
	// OnAccent is text on an Accent fill: the focused form button.
	OnAccent lipgloss.Color
	SelBg    lipgloss.Color // fill behind the selected row

	Success lipgloss.Color
	Warning lipgloss.Color
	Danger  lipgloss.Color
	Info    lipgloss.Color
	Caution lipgloss.Color // between Warning and Danger: audit grade D

	// Badge fills behind the severity text in lists.
	CriticalBg lipgloss.Color
	WarningBg  lipgloss.Color
	InfoBg     lipgloss.Color
	OKBg       lipgloss.Color

	// The audit score bar runs from ScoreLow through ScoreMid to ScoreHigh.
	ScoreLow, ScoreMid, ScoreHigh lipgloss.Color
}

// DefaultTheme is keyward's original palette, made for a near-black background.
var DefaultTheme = Theme{
	Name:       "default",
	Text:       "#E0E0E8",
	Faint:      "#4A4A5A",
	Comment:    "#6B6B80",
	Border:     "#2A2A33",
	Label:      "#C084FC",
	Accent:     "#00E5A0",
	OnAccent:   "#14131F",
	SelBg:      "#2E2B45",
	Success:    "#00E5A0",
	Warning:    "#F59E0B",
	Danger:     "#FF4D6D",
	Info:       "#C084FC",
	Caution:    "#FB923C",
	CriticalBg: "#3D0A14",
	WarningBg:  "#2D1F00",
	InfoBg:     "#1A1030",
	OKBg:       "#06251A",
	ScoreLow:   "#7C3AED",
	ScoreMid:   "#C084FC",
	ScoreHigh:  "#00E5A0",
}

// Themes lists the themes in the order Settings offers them; the first is the
// default.
var Themes = []Theme{DefaultTheme}

var current Theme

func init() { SetTheme(Themes[0]) }

// Current is the theme in use.
func Current() Theme { return current }

// Named returns the theme called name, or the default when there is none (a
// prefs file from a newer keyward may name a theme this build lacks).
func Named(name string) Theme {
	for _, t := range Themes {
		if t.Name == name {
			return t
		}
	}
	return Themes[0]
}

// SetTheme makes t the theme in use and rebuilds the kit's styles. The ui
// package rebuilds its own right after.
func SetTheme(t Theme) {
	current = t
	buildStyles()
}

var (
	faintStyle    lipgloss.Style
	labelStyle    lipgloss.Style
	accentStyle   lipgloss.Style
	selStyle      lipgloss.Style
	ruleStyle     lipgloss.Style
	dangerStyle   lipgloss.Style
	warningStyle  lipgloss.Style
	focusStyle    lipgloss.Style
	valueStyle    lipgloss.Style // a chosen value away from the cursor
	buttonStyle   lipgloss.Style
	pressStyle    lipgloss.Style
	toneStyle     map[Tone]lipgloss.Style
	toneBadgeFill map[Tone]lipgloss.Style
)

func buildStyles() {
	t, plain := current, lipgloss.NewStyle
	faintStyle = plain().Foreground(t.Faint)
	labelStyle = plain().Foreground(t.Label).Bold(true)
	accentStyle = plain().Foreground(t.Accent).Bold(true)
	selStyle = plain().Background(t.SelBg).Foreground(t.Accent).Bold(true)
	ruleStyle = plain().Foreground(t.Border)
	dangerStyle = plain().Foreground(t.Danger).Bold(true)
	warningStyle = plain().Foreground(t.Warning).Bold(true)
	focusStyle = plain().Background(t.SelBg).Foreground(t.Accent).Bold(true)
	valueStyle = plain().Foreground(t.Text)
	buttonStyle = plain().Background(t.SelBg).Foreground(t.Comment).Padding(0, 1)
	pressStyle = plain().Background(t.Accent).Foreground(t.OnAccent).Bold(true).Padding(0, 1)
	toneStyle = map[Tone]lipgloss.Style{
		ToneOK:      plain().Foreground(t.Success),
		ToneInfo:    plain().Foreground(t.Info),
		ToneWarning: plain().Foreground(t.Warning),
		ToneDanger:  plain().Foreground(t.Danger).Bold(true),
	}
	toneBadgeFill = map[Tone]lipgloss.Style{
		ToneOK:      plain().Background(t.OKBg).Foreground(t.Success).Padding(0, 1),
		ToneInfo:    plain().Background(t.InfoBg).Foreground(t.Info).Padding(0, 1),
		ToneWarning: plain().Background(t.WarningBg).Foreground(t.Warning).Padding(0, 1),
		ToneDanger:  plain().Background(t.CriticalBg).Foreground(t.Danger).Bold(true).Padding(0, 1),
	}
}

// Faint renders s in the theme's faint colour (hints, secondary text).
func Faint(s string) string { return faintStyle.Render(s) }

// Label renders s as a field label or a section title.
func Label(s string) string { return labelStyle.Render(s) }

// Accent renders s in the accent colour, bold.
func Accent(s string) string { return accentStyle.Render(s) }

// Danger and Warning render s in the error and warning colours.
func Danger(s string) string  { return dangerStyle.Render(s) }
func Warning(s string) string { return warningStyle.Render(s) }
