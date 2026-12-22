package ui

import (
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// statusLevel is the kind of message shown in the message area above the hints.
type statusLevel int

const (
	statusError   statusLevel = iota // red; stays until the tab changes or a new message replaces it
	statusNotice                     // yellow; fades after statusTimeout
	statusSuccess                    // green; fades after statusTimeout
)

// statusTimeout is how long a notice or success message stays up. Errors have
// no timeout: they stay until the user leaves the tab, so a long one can be read.
const statusTimeout = 6 * time.Second

// maxStatusLines caps a wrapped message; anything longer is cut with an ellipsis.
const maxStatusLines = 3

// statusMsg asks the root model to show text in the message area. Screens send
// it instead of rendering their own result lines, so every result looks the same
// and appears in one place.
type statusMsg struct {
	level statusLevel
	text  string
}

// showStatus returns a command that puts text in the message area.
func showStatus(level statusLevel, text string) tea.Cmd {
	return func() tea.Msg { return statusMsg{level: level, text: text} }
}

// clearStatusMsg dismisses a timed message; token must match the current
// statusToken or the tick is stale and ignored.
type clearStatusMsg struct{ token int }

// statusTimer starts the fade of a timed message. Tests swap it for one that
// never fires: their helpers run commands to the end, and a 6 s tick would
// hold each of them up.
var statusTimer = clearStatusAfter

func clearStatusAfter(token int) tea.Cmd {
	return tea.Tick(statusTimeout, func(time.Time) tea.Msg {
		return clearStatusMsg{token: token}
	})
}

var statusTone = map[statusLevel]kit.Tone{statusError: kit.ToneDanger, statusNotice: kit.ToneWarning, statusSuccess: kit.ToneOK}

// setStatus shows text at level, replacing any current message, and starts the
// fade timer for anything that is not an error.
func (m Model) setStatus(level statusLevel, text string) (Model, tea.Cmd) {
	// errors.Join puts each joined error on its own line; read them as one
	// sentence ("key rotation failed: failed to create key file: ...").
	text = strings.ReplaceAll(strings.TrimSpace(text), "\n", ": ")
	m.status = statusMsg{level: level, text: text}
	m.statusToken++
	m = m.propagateSize()
	if level == statusError {
		return m, nil
	}
	return m, statusTimer(m.statusToken)
}

// clearStatus removes the current message.
func (m Model) clearStatus() Model {
	m.status = statusMsg{}
	return m.propagateSize()
}

// clearError removes the current message if it is an error: called when the
// action that failed has now succeeded, so the old failure no longer applies.
func (m Model) clearError() Model {
	if m.status.text != "" && m.status.level == statusError {
		return m.clearStatus()
	}
	return m
}

// prompt is the pending question, if any. Questions live in the message area
// too, next to the hint that answers them.
func (m Model) prompt() string {
	if m.confirm != nil {
		return m.confirm.question
	}
	return ""
}

// messageLines renders the message area: the running operation or the status
// lines, then the input line of the screen on top. It returns nil when there
// is nothing to show.
func (m Model) messageLines() []string {
	var lines []string
	if m.busy != "" && m.confirm == nil {
		// The style is taken now, not when the spinner was made, so it follows
		// a theme switched since.
		sp := m.spinner
		sp.Style = spinnerStyle
		lines = []string{" " + sp.View() + "  " + kit.FitRight(m.busy+"…", max(m.innerWidth()-6, 1))}
	} else {
		lines = m.statusLines()
	}
	if in := m.inputLine(); in != "" {
		// One column of gutter, matching the hints bar.
		lines = append(lines, " "+in)
	}
	return lines
}

// inputLine returns the field the screen on top keeps at the bottom of the
// message area (a search or a filter), so it is typed where messages are read.
func (m Model) inputLine() string {
	if !isTab(m.active) || m.helpOpen {
		return ""
	}
	return m.top().inputLine(max(m.innerWidth()-1, 0))
}

// statusLines renders the pending confirmation, else the current status
// message, wrapped to the frame and capped at maxStatusLines.
func (m Model) statusLines() []string {
	level, text := m.status.level, m.status.text
	if p := m.prompt(); p != "" {
		level, text = statusNotice, p
	}
	if text == "" {
		return nil
	}
	// Messages and questions quote file names and errors that carry them.
	text = kit.StripControl(text)
	// Continuation lines are indented to start under the text, not the icon.
	// One column of gutter, matching the hints bar.
	prefix := " " + kit.Icon(statusTone[level]) + "  "
	indent := kit.Width(prefix)
	w := max(m.innerWidth(), indent+10)
	wrap := func(t string) []string { return strings.Split(lipgloss.NewStyle().Width(w-indent).Render(t), "\n") }
	wrapped := wrap(text)
	// Too long for the area: cut the middle, where the long path or name sits,
	// so the question's end ("This cannot be undone", "?") and an error's
	// cause stay readable.
	for total, cut := kit.Width(text), 8; len(wrapped) > maxStatusLines && cut < total; cut += 8 {
		wrapped = wrap(kit.FitMiddle(text, total-cut))
	}
	for i := range wrapped {
		if i == 0 {
			wrapped[i] = prefix + wrapped[i]
		} else {
			wrapped[i] = strings.Repeat(" ", indent) + wrapped[i]
		}
	}
	if len(wrapped) > maxStatusLines {
		wrapped = wrapped[:maxStatusLines]
		last := strings.TrimRight(wrapped[maxStatusLines-1], " ")
		if kit.Width(last) <= w-2 {
			last += " …"
		} else {
			last = kit.FitRight(last, w)
		}
		wrapped[maxStatusLines-1] = last
	}
	for i, l := range wrapped {
		wrapped[i] = statusStyle[level].Render(strings.TrimRight(l, " "))
	}
	return wrapped
}

// messageHeight is how many rows the message area takes from the screen body:
// its lines plus the blank line that separates it from the content above.
func (m Model) messageHeight() int {
	if n := len(m.messageLines()); n > 0 {
		return n + 1
	}
	return 0
}
