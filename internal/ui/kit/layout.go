package kit

import "strings"

// Section is a section title as one line width cells wide, the title set into
// a rule: "── Metadata ────────".
func Section(title string, width int) string {
	title = FitRight(title, max(width-6, 1))
	rest := max(width-Width(title)-5-RightMargin, 0)
	return " " + ruleStyle.Render("──") + " " + labelStyle.Render(title) + " " + ruleStyle.Render(strings.Repeat("─", rest))
}

// Rule is a plain horizontal rule width cells wide, inset like a table header.
func Rule(width int) string {
	return "  " + ruleStyle.Render(strings.Repeat("─", max(width-2-RightMargin, 0)))
}

// KV is a "label  value" row of a details view: the label in its own column
// labelWidth wide, the value as given (style and cut it before).
func KV(label, value string, labelWidth int) string {
	return " " + labelStyle.Render(Pad(label, labelWidth)) + "  " + value
}

// KVWidth is how much room KV leaves for the value in a row width cells wide.
func KVWidth(labelWidth, width int) int {
	return max(width-1-labelWidth-2-RightMargin, 1)
}

// Tone is the meaning a mark or a badge carries.
type Tone int

// The tones, from good to bad.
const (
	ToneOK Tone = iota
	ToneInfo
	ToneWarning
	ToneDanger
)

// WarnSign is the warning icon. main sets it to "!" on Windows, whose
// terminal fonts have no ⚠: the glyph they fall back to spills into the next
// cell.
var WarnSign = "⚠"

// Icon is the tone's icon, unstyled.
func Icon(t Tone) string {
	switch t {
	case ToneOK:
		return "✓"
	case ToneInfo:
		return "i"
	case ToneWarning:
		return WarnSign
	}
	return "✗"
}

// BadgeWidth is the cells every badge takes, so badges line up in a column:
// "✗ CRITICAL" plus its padding.
const BadgeWidth = 12

// Badge is a pill with the tone's icon and label, all the same width.
func Badge(t Tone, label string) string {
	// The padding is part of the text: a separate span for it would not get
	// badgeStart, see there.
	badge := toneBadgeFill[t].Render(" " + Pad(Icon(t)+" "+label, BadgeWidth-2) + " ")
	if current.Terminal && strings.HasPrefix(badge, "\x1b[") {
		return badgeStart + badge
	}
	return badge
}

// badgeStart ends the reverse video and bold of a selected row around a badge,
// which would swap the badge's own colours.
const badgeStart = "\x1b[22;27m"

// Mark is the tone's icon alone, for places too tight for a badge.
func Mark(t Tone) string { return toneStyle[t].Render(Icon(t)) }

// Toned renders s in the tone's colour.
func Toned(t Tone, s string) string { return toneStyle[t].Render(s) }

// SplitMin is the narrowest terminal that shows a details pane next to a list.
const SplitMin = 140

// WantsSplit reports whether a screen whose body is width cells wide shows a
// details pane. width is what setSize gave the screen: the terminal less the
// two columns of the frame's border. Every screen with a pane uses this, so
// they all switch at the same terminal width.
func WantsSplit(width int) bool { return width+2 >= SplitMin }

// SplitWidths divides width between a list and its details pane, the " │ "
// between them included.
func SplitWidths(width int) (list, details int) {
	list = width * 55 / 100
	return list, width - list - 3
}

// Split joins a list and its details pane line by line, each line of left
// padded to leftWidth so the divider stays straight.
func Split(left, right []string, leftWidth int) []string {
	n := max(len(left), len(right))
	out := make([]string, n)
	div := ruleStyle.Render(" │ ")
	for i := range n {
		var l, r string
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		out[i] = PadStyled(l, leftWidth) + div + r
	}
	return out
}
