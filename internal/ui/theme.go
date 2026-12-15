package ui

import "github.com/charmbracelet/lipgloss"

// Theme is the palette every style is built from. Its fields are roles, not
// hues, so a new theme is one more value in themes and nothing else changes.
// Screens never name a colour: they use the styles in styles.go, or th's roles
// inside a view function.
type Theme struct {
	Name string

	Text    lipgloss.Color // body text, host names, values
	Faint   lipgloss.Color // secondary text: hints, inactive tabs, placeholders
	Comment lipgloss.Color // commented-out config lines: dimmer than Text, readable
	Border  lipgloss.Color // frame, separators, the empty part of the score bar
	Label   lipgloss.Color // field labels and section titles
	Accent  lipgloss.Color // selection bar, active tab, focus
	SelBg   lipgloss.Color // fill behind the selected row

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

// ogTheme is keyward's original palette, made for a near-black background.
var ogTheme = Theme{
	Name:       "og",
	Text:       "#E0E0E8",
	Faint:      "#4A4A5A",
	Comment:    "#6B6B80",
	Border:     "#2A2A33",
	Label:      "#C084FC",
	Accent:     "#00E5A0",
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

// themes lists the themes in the order Settings offers them; the first is the
// default.
var themes = []Theme{ogTheme}

// th is the theme in use.
var th Theme

func init() { applyTheme(themes[0]) }

// themeNamed returns the theme called name, or the default when there is none
// (a prefs file from a newer keyward may name a theme this build lacks).
func themeNamed(name string) Theme {
	for _, t := range themes {
		if t.Name == name {
			return t
		}
	}
	return themes[0]
}

// applyTheme makes t the theme in use and rebuilds every style from it.
func applyTheme(t Theme) {
	th = t
	buildStyles()
}
