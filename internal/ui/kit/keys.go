package kit

import (
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
)

// Key is a key of the UI contract: what the terminal sends and how hints name
// it. Screens match keys and build hints only through these, so one key means
// one thing everywhere and is spelled the same in every hint.
type Key struct {
	keys  []string
	label string
}

// Is reports whether msg is k.
func (k Key) Is(msg tea.KeyMsg) bool { return slices.Contains(k.keys, msg.String()) }

// Bind describes k for the hints bar and the ? help.
func (k Key) Bind(desc string) key.Binding {
	return key.NewBinding(key.WithKeys(k.keys...), key.WithHelp(k.label, desc))
}

// The contract's keys. Movement has two spellings because some terminals send
// neither home/end nor shift+tab reliably.
var (
	KeyUp       = Key{[]string{"up", "k"}, "↑/k"}
	KeyDown     = Key{[]string{"down", "j"}, "↓/j"}
	KeyMove     = Key{[]string{"up", "down", "k", "j"}, "↑/↓"}
	KeyTop      = Key{[]string{"g", "home"}, "g"}
	KeyBottom   = Key{[]string{"G", "end"}, "G"}
	KeyEnds     = Key{[]string{"g", "G", "home", "end"}, "g/G"}
	KeyPageUp   = Key{[]string{"pgup", "ctrl+u"}, "pgup"}
	KeyPageDown = Key{[]string{"pgdown", "ctrl+d"}, "pgdn"}
	KeyPage     = Key{[]string{"pgup", "pgdown", "ctrl+u", "ctrl+d"}, "pgup/pgdn"}

	KeyOpen      = Key{[]string{"enter"}, "enter"}
	KeyBack      = Key{[]string{"esc"}, "esc"}
	KeyFilter    = Key{[]string{"/"}, "/"}
	KeyAdd       = Key{[]string{"a"}, "a"}
	KeyImport    = Key{[]string{"i"}, "i"}
	KeyEdit      = Key{[]string{"e"}, "e"}
	KeyDelete    = Key{[]string{"d"}, "d"}
	KeyAct       = Key{[]string{"r"}, "r"} // rename, rotate, restore: the object's own action
	KeyCopy      = Key{[]string{"c"}, "c"} // to the clipboard, nothing else
	KeyDuplicate = Key{[]string{"C"}, "C"}
	KeyMoveItem  = Key{[]string{"J", "K"}, "J/K"}
	KeyItemUp    = Key{[]string{"K"}, "K"}
	KeyItemDown  = Key{[]string{"J"}, "J"}
	KeyToggle    = Key{[]string{"t"}, "t"}
	KeySave      = Key{[]string{"s"}, "s"}
	KeyAgent     = Key{[]string{"A"}, "A"}

	KeyYes = Key{[]string{"y", "Y"}, "y"}
	KeyNo  = Key{[]string{"n", "N", "esc"}, "n / esc"}
	// KeyN is n alone, for a question whose n does something and whose esc
	// only closes it.
	KeyN = Key{[]string{"n", "N"}, "n"}

	KeyNextField = Key{[]string{"tab", "down"}, "tab"}
	KeyPrevField = Key{[]string{"shift+tab", "up"}, "shift+tab"}
	KeyFields    = Key{[]string{"tab", "shift+tab", "up", "down"}, "↑/↓ tab"}
	KeyChoose    = Key{[]string{"left", "right", " "}, "←/→"}
	KeySpace     = Key{[]string{" "}, "space"}
	// The arrow keys alone, where k/j and h/l are text being typed.
	KeyArrowUp    = Key{[]string{"up"}, "↑"}
	KeyArrowDown  = Key{[]string{"down"}, "↓"}
	KeyArrowLeft  = Key{[]string{"left"}, "←"}
	KeyArrowRight = Key{[]string{"right"}, "→"}
	KeyTab        = Key{[]string{"tab"}, "tab"}
	KeyShiftTab   = Key{[]string{"shift+tab"}, "shift+tab"}
	// KeyForceQuit quits from anywhere, even mid-operation or with a field
	// focused; the root asks first about unsaved config edits.
	KeyForceQuit = Key{[]string{"ctrl+c"}, "ctrl+c"}
	KeySubmit    = Key{[]string{"enter"}, "enter"}
	KeyCancel    = Key{[]string{"esc"}, "esc"}

	KeyNextTab = Key{[]string{"tab"}, "tab"}
	KeyPrevTab = Key{[]string{"shift+tab"}, "shift+tab"}
	KeyTabs    = Key{[]string{"tab", "shift+tab"}, "tab / shift+tab"}
	KeyJump    = Key{[]string{"1", "2", "3", "4", "5", "6"}, "1-6"}
	KeyQuit    = Key{[]string{"q"}, "q"}
	KeyHelp    = Key{[]string{"?"}, "?"}
)

// hint is one "key desc" pair of a hint line.
func hint(b key.Binding) string { return b.Help().Key + " " + b.Help().Desc }

// Hints renders bindings as one hint line w cells wide, most important first.
// The bindings in keep (the ? that lists the rest) always stay at the end;
// when the line is too long its spacing tightens, then pairs go from the end
// of bindings. Disabled bindings are left out.
func Hints(bindings, keep []key.Binding, w int) string {
	var parts, kept []string
	for _, b := range bindings {
		if b.Enabled() {
			parts = append(parts, hint(b))
		}
	}
	for _, b := range keep {
		if b.Enabled() {
			kept = append(kept, hint(b))
		}
	}
	for _, sep := range []string{"  ·  ", " · "} {
		if line := strings.Join(append(slices.Clone(parts), kept...), sep); Width(line) <= w {
			return line
		}
	}
	for len(parts) > 0 {
		parts = parts[:len(parts)-1]
		if line := strings.Join(append(slices.Clone(parts), kept...), " · "); Width(line) <= w {
			return line
		}
	}
	return FitRight(strings.Join(kept, " · "), w)
}

// HelpSection is a titled group of bindings in the ? help.
type HelpSection struct {
	Title string
	Keys  []key.Binding
}

// Help renders sections as the ? help: a title line each, then the bindings in
// two columns.
func Help(sections []HelpSection, width int) []string {
	type row struct{ key, desc string }
	cols := make([][2][]row, len(sections))
	var keyW, descW [2]int // per column, over every section
	for i, s := range sections {
		var all []row
		for _, b := range s.Keys {
			if b.Enabled() {
				all = append(all, row{b.Help().Key, b.Help().Desc})
			}
		}
		half := (len(all) + 1) / 2
		cols[i] = [2][]row{all[:half], all[half:]}
		for c := range 2 {
			for _, r := range cols[i][c] {
				keyW[c] = max(keyW[c], Width(r.key))
				descW[c] = max(descW[c], Width(r.desc))
			}
		}
	}
	// One layout for every section, so the columns line up down the page; a
	// window too narrow for two columns gets one.
	const gutter, gap = 2, 4
	room := width - RightMargin
	left := gutter + keyW[0] + 2 + descW[0]
	two := left+gap+keyW[1]+2+descW[1] <= room
	cell := func(r row, kw, w int) string {
		return Pad(r.key, kw) + "  " + FitRight(r.desc, max(w-kw-2, 1))
	}
	oneW := max(keyW[0], keyW[1])
	var lines []string
	for i, s := range sections {
		if i > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, Section(s.Title, width))
		l, r := cols[i][0], cols[i][1]
		if !two {
			for _, x := range append(append([]row{}, l...), r...) {
				lines = append(lines, strings.Repeat(" ", gutter)+cell(x, oneW, room-gutter))
			}
			continue
		}
		for j := range l {
			line := strings.Repeat(" ", gutter) + Pad(cell(l[j], keyW[0], left-gutter), left-gutter)
			if j < len(r) {
				line += strings.Repeat(" ", gap) + cell(r[j], keyW[1], room-left-gap)
			}
			lines = append(lines, strings.TrimRight(line, " "))
		}
	}
	return lines
}
