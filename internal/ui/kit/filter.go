package kit

import (
	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

// Filter is a list's "/" filter. While it is typed it is a field at the
// bottom of the message area; once enter keeps it, a note there says it is in
// effect. esc while typing, or while the note shows, clears it.
type Filter struct {
	input  textinput.Model
	off    int
	query  string
	typing bool
}

// NewFilter returns a filter with no query; placeholder says what it matches.
func NewFilter(placeholder string) Filter {
	in := textinput.New()
	in.Prompt = ""
	in.Placeholder = placeholder
	in.CharLimit = 128
	return Filter{input: in}
}

// Typing reports whether the field has the keys.
func (f Filter) Typing() bool { return f.typing }

// Query is the filter in effect ("" for none), lower-cased matching is the
// screen's business.
func (f Filter) Query() string { return f.query }

// Active reports whether a query is in effect or being typed.
func (f Filter) Active() bool { return f.typing || f.query != "" }

// Open starts typing, from the query in effect.
func (f Filter) Open() Filter {
	f.input.SetValue(f.query)
	f.input.CursorEnd()
	f.input.Focus()
	f.off = 0
	f.typing = true
	return f
}

// Clear drops the query and closes the field.
func (f Filter) Clear() Filter {
	f.query, f.typing = "", false
	f.input.SetValue("")
	f.input.Blur()
	return f
}

// Update handles a key while typing: enter keeps the query and closes the
// field, esc clears it, anything else edits it. width is the message area's
// width, which the field scrolls within. changed reports a new query.
func (f Filter) Update(msg tea.KeyMsg, width int) (Filter, bool) {
	switch {
	case KeySubmit.Is(msg):
		f.typing = false
		f.input.Blur()
		return f, false
	case KeyCancel.Is(msg):
		changed := f.query != ""
		return f.Clear(), changed
	}
	f.input, _ = f.input.Update(msg)
	f.off = InputOffset(f.off, f.input.Position(), len([]rune(f.input.Value())), fieldWidth(width))
	if q := f.input.Value(); q != f.query {
		f.query = q
		return f, true
	}
	return f, false
}

func fieldWidth(width int) int { return max(width-3, 10) }

// Line is the message-area line: the field while typing, the note while a
// query is in effect, "" otherwise.
func (f Filter) Line(width int) string {
	switch {
	case f.typing:
		return Label("/") + " " + InputView(f.input, f.off, fieldWidth(width))
	case f.query != "":
		const tail = "   (/ to edit · esc clear)"
		room := width - len("filter: ") - len([]rune(tail))
		return Faint("filter: " + FitLeft(StripControl(f.query), max(room, 8)) + tail)
	}
	return ""
}

// Keys are the filter's bindings while it is typed.
func (f Filter) Keys() []key.Binding {
	return []key.Binding{KeySubmit.Bind("keep filter"), KeyCancel.Bind("clear")}
}
