package kit

import (
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

// FormMaxWidth caps a form's width: fields stretched across a wide terminal
// are harder to read, not easier.
const FormMaxWidth = 100

// formLabelWidth is the label column of every form.
const formLabelWidth = 18

type fieldKind int

const (
	kindText fieldKind = iota
	kindPassword
	kindChoice
	kindToggle
	kindArea
	kindTags
	kindInfo
	kindButton
)

// Field is one row of a Form. Build it with the constructors below; its ID is
// how the screen reads the value back and how an error is put under it (use
// the app.Field names for fields an operation can blame).
type Field struct {
	ID    string
	Label string
	// Note is faint text after the value: what the field is for, a unit.
	Note   string
	kind   fieldKind
	hidden bool

	input textinput.Model
	off   int
	area  textarea.Model

	choices []string // choice: the options; tags: the tags
	choice  int      // choice: the selected option; tags: the cursor
	picked  map[string]bool
	on      bool

	err  string
	warn bool // err is a warning, not an error
}

func newInput(placeholder, value string, limit int) textinput.Model {
	in := textinput.New()
	in.Prompt = ""
	in.Placeholder = placeholder
	in.CharLimit = limit
	in.SetValue(value)
	return in
}

// TextField is a single-line text field.
func TextField(id, label, placeholder, value string) Field {
	// No length limit: a config value or a long path must come back whole.
	return Field{ID: id, Label: label, kind: kindText, input: newInput(placeholder, value, 0)}
}

// PasswordField is a text field that echoes bullets.
func PasswordField(id, label, placeholder string) Field {
	in := newInput(placeholder, "", 1024)
	in.EchoMode = textinput.EchoPassword
	in.EchoCharacter = '•'
	return Field{ID: id, Label: label, kind: kindPassword, input: in}
}

// ChoiceField picks one of choices with ←/→.
func ChoiceField(id, label string, choices []string, selected int) Field {
	return Field{ID: id, Label: label, kind: kindChoice, choices: choices, choice: max(min(selected, len(choices)-1), 0)}
}

// ToggleField is a yes/no box; text says what yes means.
func ToggleField(id, label, text string, on bool) Field {
	return Field{ID: id, Label: label, Note: text, kind: kindToggle, on: on}
}

// AreaField is multi-line text. In it ↑/↓ move between lines and enter
// starts a new one; ↑ on the first line and ↓ on the last leave the field,
// and tab always does.
func AreaField(id, label, placeholder, value string) Field {
	a := textarea.New()
	a.Placeholder = placeholder
	a.ShowLineNumbers = false
	a.Prompt = ""
	a.CharLimit = 0
	a.SetHeight(4)
	// MaxHeight also caps the lines one can type; 0 lifts it, and the four
	// visible rows scroll.
	a.MaxHeight = 0
	a.SetValue(value)
	a.Blur()
	return Field{ID: id, Label: label, kind: kindArea, area: a}
}

// TagsField picks any number of tags: ←/→ move, space toggles.
func TagsField(id, label string, tags, picked []string) Field {
	p := map[string]bool{}
	for _, t := range picked {
		p[t] = true
	}
	return Field{ID: id, Label: label, kind: kindTags, choices: tags, picked: p}
}

// InfoField is a row that shows a value and takes no focus ("will create").
func InfoField(id, label, value string) Field {
	return Field{ID: id, Label: label, Note: value, kind: kindInfo}
}

// Button is the form's action, its last row; enter on it submits the form.
func Button(id, label string) Field {
	return Field{ID: id, Label: label, kind: kindButton}
}

func (f Field) focusable() bool { return !f.hidden && f.kind != kindInfo }

// FormEvent is what a key did to the form.
type FormEvent int

// The form events.
const (
	FormNone   FormEvent = iota
	FormSubmit           // enter on the button: validate and run
	FormCancel           // esc: close the form
	FormEdit             // a value changed
)

// Form is a column of labelled fields ending in a button. ↑/↓ and
// tab/shift+tab move between fields, ←/→ and space change choices, enter goes
// to the next field and, on the button, submits; esc cancels.
type Form struct {
	Title  string
	fields []Field
	focus  int
	width  int
	height int
	offset int
	center bool // the button sits in the middle of the form, not under the labels
}

// NewForm builds a form; the focus starts on the first field that takes it.
func NewForm(title string, fields ...Field) Form {
	f := Form{Title: title, fields: fields, focus: -1}
	return f.move(1)
}

func (f Form) index(id string) int {
	return slices.IndexFunc(f.fields, func(x Field) bool { return x.ID == id })
}

// CenterButton puts the button in the middle of the form's width: for a form
// that stands alone in the middle of the screen (unlock, first run).
func (f Form) CenterButton() Form {
	f.center = true
	return f
}

// SetSize gives the form the body size it draws in.
func (f Form) SetSize(width, height int) Form {
	f.width, f.height = width, height
	return f.focusInput()
}

func (f Form) formWidth() int { return min(f.width, FormMaxWidth) }

// valueWidth is the room after the gutter, the label and the gap.
func (f Form) valueWidth() int {
	return max(f.formWidth()-2-formLabelWidth-2-RightMargin, 10)
}

// Focused is the ID of the field with the focus.
func (f Form) Focused() string {
	if f.focus < 0 {
		return ""
	}
	return f.fields[f.focus].ID
}

// Focus puts the focus on field id.
func (f Form) Focus(id string) Form {
	if i := f.index(id); i >= 0 && f.fields[i].focusable() {
		f.focus = i
	}
	return f.focusInput()
}

// move steps the focus by dir to the next field that takes it, stopping at
// the first and the last.
func (f Form) move(dir int) Form {
	for i := f.focus + dir; i >= 0 && i < len(f.fields); i += dir {
		if f.fields[i].focusable() {
			f.focus = i
			break
		}
	}
	return f.focusInput()
}

// focusInput gives the text input under the focus its cursor and every other
// one none.
func (f Form) focusInput() Form {
	f.fields = slices.Clone(f.fields)
	for i := range f.fields {
		fd := &f.fields[i]
		switch fd.kind {
		case kindText, kindPassword:
			if i == f.focus {
				fd.input.Focus()
			} else {
				fd.input.Blur()
			}
		case kindArea:
			fd.area.SetWidth(f.valueWidth())
			if i == f.focus {
				fd.area.Focus()
			} else {
				fd.area.Blur()
			}
		}
	}
	return f
}

// Update handles a message for the field with the focus.
func (f Form) Update(msg tea.Msg) (Form, FormEvent, tea.Cmd) {
	km, isKey := msg.(tea.KeyMsg)
	if f.focus < 0 {
		if isKey && KeyCancel.Is(km) {
			return f, FormCancel, nil
		}
		return f, FormNone, nil
	}
	f.fields = slices.Clone(f.fields)
	fd := &f.fields[f.focus]
	if !isKey {
		var cmd tea.Cmd
		switch fd.kind {
		case kindText, kindPassword:
			fd.input, cmd = fd.input.Update(msg)
		case kindArea:
			fd.area, cmd = fd.area.Update(msg)
		}
		return f, FormNone, cmd
	}

	switch {
	case KeyCancel.Is(km):
		return f, FormCancel, nil
	case KeyTab.Is(km):
		return f.move(1), FormNone, nil
	case KeyShiftTab.Is(km):
		return f.move(-1), FormNone, nil
	}

	switch fd.kind {
	case kindArea:
		switch {
		case KeyArrowUp.Is(km) && fd.area.Line() == 0:
			return f.move(-1), FormNone, nil
		case KeyArrowDown.Is(km) && fd.area.Line() >= fd.area.LineCount()-1:
			return f.move(1), FormNone, nil
		}
		before := fd.area.Value()
		var cmd tea.Cmd
		fd.area, cmd = fd.area.Update(km)
		return f.edited(before != fd.area.Value()), editEvent(before != fd.area.Value()), cmd
	case kindButton:
		switch {
		case KeySubmit.Is(km):
			return f, FormSubmit, nil
		}
	}

	switch {
	case KeyArrowDown.Is(km):
		return f.move(1), FormNone, nil
	case KeyArrowUp.Is(km):
		return f.move(-1), FormNone, nil
	case KeySubmit.Is(km):
		return f.move(1), FormNone, nil
	}

	switch fd.kind {
	case kindChoice:
		if KeyChoose.Is(km) && len(fd.choices) > 0 {
			step := 1
			if KeyArrowLeft.Is(km) {
				step = len(fd.choices) - 1
			}
			fd.choice = (fd.choice + step) % len(fd.choices)
			return f.edited(true), FormEdit, nil
		}
	case kindToggle:
		if KeyChoose.Is(km) {
			fd.on = !fd.on
			return f.edited(true), FormEdit, nil
		}
	case kindTags:
		switch {
		case KeyArrowLeft.Is(km):
			fd.choice = max(fd.choice-1, 0)
		case KeyArrowRight.Is(km):
			fd.choice = min(fd.choice+1, len(fd.choices)-1)
		case KeySpace.Is(km):
			if len(fd.choices) > 0 {
				t := fd.choices[fd.choice]
				fd.picked[t] = !fd.picked[t]
				return f.edited(true), FormEdit, nil
			}
		}
		return f, FormNone, nil
	case kindText, kindPassword:
		before := fd.input.Value()
		var cmd tea.Cmd
		fd.input, cmd = fd.input.Update(km)
		fd.off = InputOffset(fd.off, fd.input.Position(), len([]rune(fd.input.Value())), f.valueWidth())
		changed := before != fd.input.Value()
		return f.edited(changed), editEvent(changed), cmd
	}
	return f, FormNone, nil
}

func editEvent(changed bool) FormEvent {
	if changed {
		return FormEdit
	}
	return FormNone
}

// edited clears the error under the field being edited: what it said is
// about the value that is no longer there.
func (f Form) edited(changed bool) Form {
	if changed && f.focus >= 0 {
		f.fields[f.focus].err, f.fields[f.focus].warn = "", false
	}
	return f
}

// Value is the text of field id as typed.
func (f Form) Value(id string) string {
	if i := f.index(id); i >= 0 {
		switch f.fields[i].kind {
		case kindArea:
			return f.fields[i].area.Value()
		case kindChoice:
			if c := f.fields[i].choices; len(c) > 0 {
				return c[f.fields[i].choice]
			}
		default:
			return f.fields[i].input.Value()
		}
	}
	return ""
}

// Choice is the index selected in choice field id.
func (f Form) Choice(id string) int {
	if i := f.index(id); i >= 0 {
		return f.fields[i].choice
	}
	return 0
}

// On is toggle field id's state.
func (f Form) On(id string) bool {
	if i := f.index(id); i >= 0 {
		return f.fields[i].on
	}
	return false
}

// Tags are the tags picked in tags field id, in the field's order.
func (f Form) Tags(id string) []string {
	var out []string
	if i := f.index(id); i >= 0 {
		for _, t := range f.fields[i].choices {
			if f.fields[i].picked[t] {
				out = append(out, t)
			}
		}
	}
	return out
}

// SetOn turns toggle field id on or off.
func (f Form) SetOn(id string, on bool) Form {
	if i := f.index(id); i >= 0 {
		f.fields = slices.Clone(f.fields)
		f.fields[i].on = on
	}
	return f
}

// Set replaces the text of field id.
func (f Form) Set(id, value string) Form {
	if i := f.index(id); i >= 0 {
		f.fields = slices.Clone(f.fields)
		switch f.fields[i].kind {
		case kindArea:
			f.fields[i].area.SetValue(value)
		case kindInfo:
			f.fields[i].Note = value
		default:
			f.fields[i].input.SetValue(value)
			f.fields[i].off = 0
		}
	}
	return f
}

// SetNote replaces the faint text after field id's value.
func (f Form) SetNote(id, note string) Form {
	if i := f.index(id); i >= 0 {
		f.fields = slices.Clone(f.fields)
		f.fields[i].Note = note
	}
	return f
}

// Show shows or hides field id; a hidden field keeps its value.
func (f Form) Show(id string, visible bool) Form {
	if i := f.index(id); i >= 0 {
		f.fields = slices.Clone(f.fields)
		f.fields[i].hidden = !visible
		if !visible && i == f.focus {
			f = f.move(1)
		}
	}
	return f
}

// SetError puts msg under field id, as an error, and moves the focus there.
func (f Form) SetError(id, msg string) Form { return f.mark(id, msg, false) }

// SetWarning puts msg under field id as a warning ("press enter again to …").
func (f Form) SetWarning(id, msg string) Form { return f.mark(id, msg, true) }

func (f Form) mark(id, msg string, warn bool) Form {
	if i := f.index(id); i >= 0 {
		f.fields = slices.Clone(f.fields)
		f.fields[i].err, f.fields[i].warn = msg, warn
		return f.Focus(id)
	}
	return f
}

// Error is the message under field id ("" for none).
func (f Form) Error(id string) string {
	if i := f.index(id); i >= 0 {
		return f.fields[i].err
	}
	return ""
}

// ClearErrors removes every message under the fields.
func (f Form) ClearErrors() Form {
	f.fields = slices.Clone(f.fields)
	for i := range f.fields {
		f.fields[i].err, f.fields[i].warn = "", false
	}
	return f
}

// ClearSecrets empties the password fields, so a passphrase does not stay in
// memory once the form has handed it on or was cancelled.
func (f Form) ClearSecrets() Form {
	f.fields = slices.Clone(f.fields)
	for i := range f.fields {
		if f.fields[i].kind == kindPassword {
			f.fields[i].input.SetValue("")
		}
	}
	return f
}

// Keys are the bindings for the field with the focus.
func (f Form) Keys() []key.Binding {
	out := []key.Binding{KeyFields.Bind("field")}
	if f.focus >= 0 {
		switch fd := f.fields[f.focus]; fd.kind {
		case kindChoice:
			out = append(out, KeyChoose.Bind("choose"))
		case kindToggle:
			out = append(out, KeySpace.Bind("toggle"))
		case kindTags:
			out = append(out, KeyChoose.Bind("move"), KeySpace.Bind("toggle tag"))
		case kindButton:
			out = append(out, KeySubmit.Bind(strings.ToLower(fd.Label)))
		}
		if k := f.fields[f.focus].kind; k != kindButton && k != kindArea {
			out = append(out, KeySubmit.Bind("next"))
		}
	}
	return append(out, KeyCancel.Bind("cancel"))
}

// View draws the form in its size: the title, then the rows, scrolled so the
// field with the focus shows when the form is taller than the screen.
func (f Form) View() string {
	w := f.formWidth()
	lines := []string{Section(f.Title, w)}
	focusTop, focusBottom := 0, 0
	for i, fd := range f.fields {
		if fd.hidden {
			continue
		}
		if fd.kind == kindButton {
			lines = append(lines, "")
		}
		if i == f.focus {
			focusTop = len(lines)
		}
		lines = append(lines, f.row(i)...)
		if fd.err != "" {
			lines = append(lines, f.errorLines(fd)...)
		}
		if i == f.focus {
			focusBottom = len(lines)
		}
	}
	if f.height <= 0 || len(lines) <= f.height {
		return strings.Join(lines, "\n")
	}
	off := min(f.offset, len(lines)-f.height)
	if focusTop < off {
		off = focusTop
	}
	if focusBottom > off+f.height {
		off = focusBottom - f.height
	}
	return strings.Join(lines[off:off+f.height], "\n")
}

// maxErrorLines caps the message under a field; a longer one loses its
// middle, so its cause at the end still shows.
const maxErrorLines = 3

// errorLines is the message under a field, starting in the value column and
// wrapped to it.
func (f Form) errorLines(fd Field) []string {
	indent := strings.Repeat(" ", 2+formLabelWidth+2)
	text, paint := "✗ "+fd.err, Danger
	if fd.warn {
		text, paint = WarnSign+" "+fd.err, Warning
	}
	w := max(f.valueWidth(), 8)
	lines := Wrap(text, w)
	for total, cut := Width(text), 8; len(lines) > maxErrorLines && cut < total; cut += 8 {
		lines = Wrap(FitMiddle(text, total-cut), w)
	}
	for i, l := range lines {
		lines[i] = indent + paint(l)
	}
	return lines
}

func (f Form) row(i int) []string {
	fd := f.fields[i]
	focused := i == f.focus
	if fd.kind == kindButton {
		// The fill shows the focus, so the button has no accent bar.
		pill := buttonStyle.Render(fd.Label)
		if focused {
			pill = pressStyle.Render(fd.Label)
		}
		if f.center {
			return []string{strings.Repeat(" ", max((f.formWidth()-Width(pill))/2, 0)) + pill}
		}
		return []string{Gutter(false) + pill}
	}
	head := Gutter(focused) + labelStyle.Render(Pad(fd.Label, formLabelWidth)) + "  "
	vw := f.valueWidth()
	note := func(used int) string {
		if fd.Note == "" || vw-used < 4 {
			return ""
		}
		return "  " + Faint(FitRight(fd.Note, vw-used-2))
	}
	switch fd.kind {
	case kindText, kindPassword:
		v := InputView(fd.input, fd.off, vw)
		return []string{head + v + note(Width(v))}
	case kindChoice:
		var parts []string
		for j, c := range fd.choices {
			switch {
			case j == fd.choice && focused:
				parts = append(parts, focusStyle.Render("‹ "+c+" ›"))
			case j == fd.choice:
				// Accent marks only what the cursor is on.
				parts = append(parts, valueStyle.Render(c))
			default:
				parts = append(parts, Faint(c))
			}
		}
		v := strings.Join(parts, "   ")
		return []string{head + v + note(Width(v))}
	case kindToggle:
		box := "[ ]"
		if fd.on {
			box = "[x]"
		}
		if focused {
			box = focusStyle.Render(box)
		} else if fd.on {
			box = valueStyle.Render(box)
		}
		return []string{head + box + note(3)}
	case kindTags:
		var parts []string
		for j, t := range fd.choices {
			text := t
			if fd.picked[t] {
				text = "[" + t + "]"
			}
			switch {
			case focused && j == fd.choice:
				parts = append(parts, focusStyle.Render(text))
			case fd.picked[t]:
				parts = append(parts, valueStyle.Render(text))
			default:
				parts = append(parts, Faint(text))
			}
		}
		// The tags wrap within the value column rather than run into the margin.
		indent := strings.Repeat(" ", 2+formLabelWidth+2)
		out, line := []string{}, ""
		for _, p := range parts {
			switch {
			case line == "":
				line = p
			case Width(line)+2+Width(p) <= vw:
				line += "  " + p
			default:
				out = append(out, line)
				line = p
			}
		}
		out = append(out, line)
		for i := range out {
			if i == 0 {
				out[i] = head + out[i]
			} else {
				out[i] = indent + out[i]
			}
		}
		return out
	case kindArea:
		rows := strings.Split(fd.area.View(), "\n")
		indent := strings.Repeat(" ", 2+formLabelWidth+2)
		out := []string{head + rows[0]}
		for _, r := range rows[1:] {
			out = append(out, indent+r)
		}
		return out
	case kindInfo:
		var out []string
		for j, l := range strings.Split(fd.Note, "\n") {
			l = Faint(FitLeft(l, vw))
			if j == 0 {
				out = append(out, Gutter(false)+Faint(Pad(fd.Label, formLabelWidth))+"  "+l)
			} else {
				out = append(out, strings.Repeat(" ", 2+formLabelWidth+2)+l)
			}
		}
		return out
	}
	return nil
}
