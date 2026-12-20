package ui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/key"

	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// chromeRows is what the frame takes from its rows besides the body: the
// header (tabs and a rule) and the hints bar (a rule and the hints). The
// borders are counted in frameRows.
const chromeRows = 4

// frameRows is the rows inside the border. The frame is one row shorter than
// the terminal, and its border takes a row above and below.
func (m Model) frameRows() int { return max(m.height-3, 0) }

// tooSmall reports whether the terminal is below the smallest size keyward
// draws in. A size not reported yet (0) is not too small.
func (m Model) tooSmall() bool {
	return m.width > 0 && m.height > 0 && (m.width < minWidth || m.height < minHeight)
}

// View satisfies tea.Model.
func (m Model) View() string {
	if m.consoleHost {
		return kit.ConsoleSafe(m.frame())
	}
	return kit.PortableClusters(m.frame())
}

func (m Model) frame() string {
	if m.tooSmall() {
		return m.tooSmallView()
	}
	header := m.header()
	hints := m.hintsBar()
	message := m.messageLines()

	rows := m.frameRows() - len(header) - len(hints)
	if len(message) > 0 {
		rows -= len(message) + 1
	}
	var body []string
	if m.helpOpen {
		body = m.helpView()
		if len(body) > rows && rows > 1 {
			body = append(body[:rows-1], kit.Faint("  … the window is too short to list every key"))
		}
	} else {
		body = strings.Split(strings.TrimRight(m.viewTop(), "\n"), "\n")
	}
	lines := append([]string{}, header...)
	lines = append(lines, body...)
	for i := len(body); i < rows; i++ {
		lines = append(lines, "")
	}
	if len(message) > 0 {
		lines = append(lines, "")
		lines = append(lines, message...)
	}
	lines = append(lines, hints...)
	return frameStyle.Render(strings.Join(lines, "\n"))
}

func (m Model) viewTop() string {
	switch m.active {
	case ScreenSetup:
		return m.setupView.view()
	case ScreenUnlock:
		return m.unlockView.view()
	}
	return m.top().view()
}

// tooSmallView asks for a larger window instead of drawing a broken frame.
func (m Model) tooSmallView() string {
	w := max(m.width-2, 1)
	next := "make the window larger or press q to quit"
	switch {
	case m.confirm != nil:
		next = "make the window larger to answer the question"
	case !m.quitsOnQ():
		next = "make the window larger to go on"
	}
	text := []string{
		"",
		fmt.Sprintf("terminal is %dx%d, keyward needs at least %dx%d", m.width, m.height, minWidth, minHeight),
		next,
		"",
	}
	var lines []string
	for _, t := range text {
		for _, l := range kit.Wrap(t, max(w-4, 1)) {
			lines = append(lines, kit.FitRight("  "+l, w))
		}
	}
	if max(m.height-3, 1) < len(lines) {
		lines = lines[:max(m.height-3, 1)]
	}
	return frameStyle.Width(w).Render(strings.Join(lines, "\n"))
}

// header is the tabs line, with the screen's summary at its right end when it
// fits, and the rule under it. Before the vault is open there are no tabs.
func (m Model) header() []string {
	w := m.innerWidth()
	rule := titleSepStyle.Render(strings.Repeat("─", w))
	left := " " + titleAppStyle.Render("Keyward") + "  "
	if !isTab(m.active) {
		return []string{left, rule}
	}
	for _, s := range tabScreens {
		if s == m.active {
			left += tabActiveStyle.Render(tabLabels[s])
		} else {
			left += tabInactiveStyle.Render(tabLabels[s])
		}
	}
	// A layer with nothing to say keeps the tab's summary ("8 keys" over a
	// key's details).
	sum := m.top().summary()
	if sum == "" {
		sum = m.tabScreen(m.active).summary()
	}
	if sum != "" && kit.Width(sum) <= summaryRoom(w) {
		gap := w - kit.Width(left) - kit.Width(sum) - 1
		left += strings.Repeat(" ", gap) + titleRightStyle.Render(sum)
	}
	return []string{left, rule}
}

// headerLeft is the app name and the tabs, which is as wide whichever tab is
// active: both tab styles pad by one cell on each side.
func headerLeft() string {
	left := " " + titleAppStyle.Render("Keyward") + "  "
	for _, s := range tabScreens {
		left += tabInactiveStyle.Render(tabLabels[s])
	}
	return left
}

// summaryRoom is how many cells the header leaves for a screen's summary in a
// body width cells wide (what setSize gave the screen). A summary longer than
// that is not shown, so a screen with a long one picks a shorter form by it.
// One cell of gap is enough: the tab before it already pads by one.
func summaryRoom(width int) int {
	return max(width-kit.Width(headerLeft())-2, 0)
}

// globalBindings are the keys that work on every tab while nothing captures
// them; they give way first when the hints do not fit.
func globalBindings() []key.Binding {
	return []key.Binding{kit.KeyQuit.Bind("quit"), kit.KeyTabs.Bind("screens")}
}

// hintsBar is the rule and the hint line at the bottom of the frame.
func (m Model) hintsBar() []string {
	w := m.innerWidth()
	rule := statusSepStyle.Render(strings.Repeat("─", w))
	style := statusBarStyle
	var line string
	switch {
	case m.confirm != nil:
		// The answer keys read together with the question above them, even
		// over a running operation (ctrl+c asks about unsaved config there).
		style = warnMsgStyle
		line = kit.Hints(m.confirm.answerKeys(), nil, w-1)
	case m.busy != "":
		line = "working, ctrl+c quits"
	case m.helpOpen:
		line = kit.Hints([]key.Binding{kit.KeyBack.Bind("close")}, nil, w-1)
	case m.active == ScreenSetup:
		line = kit.Hints(m.setupView.bindings(), nil, w-1)
	case m.active == ScreenUnlock:
		line = kit.Hints(m.unlockView.bindings(), nil, w-1)
	default:
		top := m.top()
		if top.capturing() {
			line = kit.Hints(top.bindings(), nil, w-1)
		} else {
			line = kit.Hints(append(top.bindings(), globalBindings()...), []key.Binding{kit.KeyHelp.Bind("keys")}, w-1)
		}
	}
	return []string{rule, style.Render(kit.FitRight(" "+line, w))}
}

// movement are the help keys of the list and scroll keys every tab has; the
// help lists them once, under Everywhere, not again for each screen.
var movement = map[string]bool{}

func init() {
	for _, k := range []kit.Key{kit.KeyUp, kit.KeyDown, kit.KeyMove, kit.KeyTop, kit.KeyBottom,
		kit.KeyEnds, kit.KeyPageUp, kit.KeyPageDown, kit.KeyPage} {
		movement[k.Bind("").Help().Key] = true
	}
}

// helpView lists every key of the screen on top, then the ones that work
// everywhere.
func (m Model) helpView() []string {
	top := m.top()
	keys := top.bindings()
	if hb, ok := top.(helpBinder); ok {
		keys = hb.helpBindings()
	}
	keys = slices.DeleteFunc(slices.Clone(keys), func(b key.Binding) bool { return movement[b.Help().Key] })
	// The first four fill the left column, the rest the right: the long keys
	// (g/G, tab / shift+tab) go right so the left column stays narrow.
	everywhere := []key.Binding{
		kit.KeyMove.Bind("move"),
		kit.KeyPage.Bind("page"),
		kit.KeyJump.Bind("go to screen"),
		kit.KeyHelp.Bind("this help"),
		kit.KeyEnds.Bind("first / last"),
		kit.KeyTabs.Bind("next / previous screen"),
		kit.KeyQuit.Bind("quit"),
	}
	return kit.Help([]kit.HelpSection{
		{Title: "Keys on " + tabLabels[m.active], Keys: keys},
		{Title: "Everywhere", Keys: everywhere},
	}, m.innerWidth())
}
