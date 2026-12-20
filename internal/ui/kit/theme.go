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
	// Terminal marks a theme built on the terminal's own text and background: a
	// role left empty is the terminal's text colour, the selection is reversed,
	// badges are OnAccent text on their fill, and weight and underline tell apart
	// what other themes tell apart by shade.
	Terminal bool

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

// DefaultTheme is keyward's own palette for a dark background. Secondary text,
// lines and the selection show on a dark grey terminal too, not only on black.
var DefaultTheme = Theme{
	Name:       "default",
	Text:       "#E0E0E8",
	Faint:      "#7A7A92",
	Comment:    "#9494AD",
	Border:     "#4C4C60",
	Label:      "#C084FC",
	Accent:     "#00E5A0",
	OnAccent:   "#14131F",
	SelBg:      "#3A3660",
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

// DarkTheme is the default made brighter: secondary text and hints read more
// easily on a dark background.
var DarkTheme = Theme{
	Name:       "dark",
	Text:       "#F2F2F7",
	Faint:      "#8A8AA3",
	Comment:    "#A3A3B8",
	Border:     "#525268",
	Label:      "#D8B4FE",
	Accent:     "#5EEAD4",
	OnAccent:   "#0B0B12",
	SelBg:      "#33426A",
	Success:    "#4ADE80",
	Warning:    "#FACC15",
	Danger:     "#FB7185",
	Info:       "#93C5FD",
	Caution:    "#FB923C",
	CriticalBg: "#4C0519",
	WarningBg:  "#422006",
	InfoBg:     "#172554",
	OKBg:       "#052E16",
	ScoreLow:   "#60A5FA",
	ScoreMid:   "#A78BFA",
	ScoreHigh:  "#5EEAD4",
}

// LightTheme is for a light terminal: keyward never paints the background, so
// it shows whatever the terminal has.
var LightTheme = Theme{
	Name:       "light",
	Text:       "#1F2328",
	Faint:      "#6E7781",
	Comment:    "#57606A",
	Border:     "#AFB8C1",
	Label:      "#8250DF",
	Accent:     "#08724F",
	OnAccent:   "#FFFFFF",
	SelBg:      "#EDE7FB",
	Success:    "#1A7F37",
	Warning:    "#9A6700",
	Danger:     "#CF222E",
	Info:       "#8250DF",
	Caution:    "#BC4C00",
	CriticalBg: "#FFEBE9",
	WarningBg:  "#FFF8C5",
	InfoBg:     "#F5F0FF",
	OKBg:       "#DAFBE1",
	ScoreLow:   "#8250DF",
	ScoreMid:   "#B392F0",
	ScoreHigh:  "#1A7F37",
}

// HighContrastTheme reads on a dark and on a light terminal alike: text is the
// terminal's own, the selection is that text reversed, and the 16 colours,
// whose shades the terminal's palette decides, only fill badges and the score.
// Red is the one hue used for text; it is legible on both backgrounds.
var HighContrastTheme = Theme{
	Name:     "high contrast",
	Terminal: true,
	// Black from the 256 colours: many terminals draw bold text in colour 0 grey.
	OnAccent:   "16",
	Danger:     "9",
	CriticalBg: "9",
	WarningBg:  "3",
	InfoBg:     "6",
	OKBg:       "2",
	ScoreLow:   "9",
	ScoreMid:   "3",
	ScoreHigh:  "2",
}

// Themes lists the themes in the order Settings offers them; the first is the
// default.
var Themes = []Theme{DefaultTheme, DarkTheme, LightTheme, HighContrastTheme}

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

// Selection is the style of whatever the cursor is on: the selected row, the
// focused value, the active tab.
func (t Theme) Selection() lipgloss.Style {
	if t.Terminal {
		return lipgloss.NewStyle().Reverse(true).Bold(true)
	}
	return lipgloss.NewStyle().Background(t.SelBg).Foreground(t.Accent).Bold(true)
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
	selStyle = t.Selection()
	ruleStyle = plain().Foreground(t.Border)
	dangerStyle = plain().Foreground(t.Danger).Bold(true)
	warningStyle = plain().Foreground(t.Warning).Bold(true)
	focusStyle = t.Selection()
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
		ToneOK:      plain().Background(t.OKBg).Foreground(t.Success),
		ToneInfo:    plain().Background(t.InfoBg).Foreground(t.Info),
		ToneWarning: plain().Background(t.WarningBg).Foreground(t.Warning),
		ToneDanger:  plain().Background(t.CriticalBg).Foreground(t.Danger).Bold(true),
	}
	if t.Terminal {
		valueStyle = plain().Bold(true).Underline(true)
		buttonStyle = plain().Underline(true).Padding(0, 1)
		pressStyle = t.Selection().Padding(0, 1)
		for tone, st := range toneBadgeFill {
			toneBadgeFill[tone] = st.Foreground(t.OnAccent).Bold(false)
		}
	}
}

// Faint renders s in the theme's faint colour (hints, secondary text).
func Faint(s string) string { return faintStyle.Render(s) }

// Label renders s as a field label or a section title.
func Label(s string) string { return labelStyle.Render(s) }

// Accent renders s in the accent colour, bold.
func Accent(s string) string { return accentStyle.Render(s) }

// Chosen renders the picked option of several while the cursor is elsewhere.
func Chosen(s string) string { return valueStyle.Render(s) }

// Danger and Warning render s in the error and warning colours.
func Danger(s string) string  { return dangerStyle.Render(s) }
func Warning(s string) string { return warningStyle.Render(s) }
