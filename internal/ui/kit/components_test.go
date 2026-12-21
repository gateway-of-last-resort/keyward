package kit

import (
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func press(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "shift+tab":
		return tea.KeyMsg{Type: tea.KeyShiftTab}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "left":
		return tea.KeyMsg{Type: tea.KeyLeft}
	case "right":
		return tea.KeyMsg{Type: tea.KeyRight}
	case "home":
		return tea.KeyMsg{Type: tea.KeyHome}
	case "end":
		return tea.KeyMsg{Type: tea.KeyEnd}
	case "pgup":
		return tea.KeyMsg{Type: tea.KeyPgUp}
	case "pgdown":
		return tea.KeyMsg{Type: tea.KeyPgDown}
	case "space":
		return tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
	case "backspace":
		return tea.KeyMsg{Type: tea.KeyBackspace}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

// The cursor stops at both ends instead of wrapping around, and every list
// has the same jumps.
func TestList_Navigation(t *testing.T) {
	l := NewList(10).SetRows(4)
	step := func(key string, want int) {
		t.Helper()
		var ok bool
		l, ok = l.Update(press(key))
		if !ok {
			t.Fatalf("%s not handled", key)
		}
		if l.Cursor() != want {
			t.Fatalf("after %s cursor = %d, want %d", key, l.Cursor(), want)
		}
	}
	step("up", 0)
	step("k", 0)
	step("down", 1)
	step("j", 2)
	step("G", 9)
	step("down", 9)
	step("g", 0)
	step("end", 9)
	step("home", 0)
	step("pgdown", 4)
	step("pgdown", 8)
	step("pgdown", 9)
	step("pgup", 5)
	if _, ok := l.Update(press("x")); ok {
		t.Error("an unrelated key must be left to the screen")
	}
}

// The window moves only when the cursor reaches an edge, and the indicator
// says which items show.
func TestFooter(t *testing.T) {
	for _, tc := range []struct{ n, height, rows int }{
		{n: 5, height: 10, rows: 10},
		{n: 10, height: 10, rows: 10},
		{n: 11, height: 10, rows: 8},
		{n: 50, height: 2, rows: 1},
	} {
		if got := ListRows(tc.n, tc.height); got != tc.rows {
			t.Errorf("ListRows(%d, %d) = %d, want %d", tc.n, tc.height, got, tc.rows)
		}
	}
	if Footer("") != nil || NewList(3).SetRows(5).Footer() != nil {
		t.Error("nothing to scroll needs no footer")
	}
	f := NewList(20).SetRows(ListRows(20, 10)).Footer()
	if len(f) != 2 || f[0] != "" || !strings.HasSuffix(f[1], "1–8 of 20") || Width(f[1]) != 2+len("1-8 of 20") {
		t.Errorf("footer = %q, want an empty line and the indicator after the gutter", f)
	}
	if got := Indicator(0, 27, 27); got != "" {
		t.Errorf("a view that shows everything has no indicator: %q", got)
	}
}

func TestList_WindowAndIndicator(t *testing.T) {
	l := NewList(10).SetRows(4)
	for range 5 {
		l, _ = l.Update(press("down"))
	}
	if s, e := l.Window(); s != 2 || e != 6 {
		t.Fatalf("window = %d..%d, want 2..6", s, e)
	}
	l, _ = l.Update(press("up"))
	if s, _ := l.Window(); s != 2 {
		t.Fatalf("moving up inside the window scrolled it to %d", s)
	}
	if got := l.Indicator(); got != "3–6 of 10" {
		t.Errorf("Indicator = %q", got)
	}
	if NewList(3).SetRows(5).Indicator() != "" {
		t.Error("a list that fits needs no indicator")
	}
	if l = l.SetLen(2); l.Cursor() != 1 {
		t.Errorf("shrinking keeps the cursor on an item: %d", l.Cursor())
	}
	if l = NewList(0); l.Cursor() != 0 {
		t.Error("empty list")
	}
}

func TestRow_FillsTheWholeWidth(t *testing.T) {
	if got := Width(Row("abc", 20, true)); got != 20 {
		t.Errorf("selected row is %d cells, want 20", got)
	}
	if got := Row("abc", 20, false); got != "  abc" {
		t.Errorf("plain row = %q", got)
	}
}

func TestFilter(t *testing.T) {
	f := NewFilter("name")
	if f.Line(60) != "" || f.Active() {
		t.Fatal("a new filter shows nothing")
	}
	f = f.Open()
	var changed bool
	for _, r := range "ab" {
		f, changed = f.Update(press(string(r)), 60)
	}
	if !changed || f.Query() != "ab" || !f.Typing() {
		t.Fatalf("query = %q typing=%v changed=%v", f.Query(), f.Typing(), changed)
	}
	f, _ = f.Update(press("enter"), 60)
	if f.Typing() || f.Query() != "ab" || !strings.Contains(f.Line(60), "filter: ab") {
		t.Fatalf("enter keeps the query: typing=%v line=%q", f.Typing(), f.Line(60))
	}
	f = f.Open()
	f, changed = f.Update(press("esc"), 60)
	if !changed || f.Query() != "" || f.Active() {
		t.Fatal("esc clears the query")
	}
	long := NewFilter("").Open()
	for range 100 {
		long, _ = long.Update(press("x"), 40)
	}
	if w := Width(long.Line(40)); w > 40 {
		t.Errorf("filter line is %d cells in a 40-cell area", w)
	}
}

func TestTable_DropsColumnsByPriority(t *testing.T) {
	cols := []Column{
		{Title: "Name", Min: 10},
		{Title: "Algorithm", Width: 10},
		{Title: "Agent", Width: 5, Drop: 2},
		{Title: "Comment", Width: 20, Drop: 1},
		{Title: "Status", Width: 12},
	}
	wide := NewTable(100, cols...)
	if !wide.Shown(2) || !wide.Shown(3) {
		t.Fatal("everything fits at 100")
	}
	if got := 10 + 5 + 20 + 12 + 4*colGap + wide.ColWidth(0); got != 100 {
		t.Errorf("columns take %d cells, want 100", got)
	}
	mid := NewTable(60, cols...)
	if mid.Shown(2) || !mid.Shown(3) {
		t.Errorf("Agent (Drop 2) goes before Comment (Drop 1): agent=%v comment=%v", mid.Shown(2), mid.Shown(3))
	}
	narrow := NewTable(40, cols...)
	if narrow.Shown(2) || narrow.Shown(3) || !narrow.Shown(0) || !narrow.Shown(4) {
		t.Error("only the columns with Drop 0 stay at 40")
	}
	row := narrow.Row(Cell{Text: "/a/very/long/path/to/a/key", CutHead: true}, Cell{Text: "ed25519"}, Cell{}, Cell{}, Cell{Text: "OK"})
	if Width(row) > 40 {
		t.Errorf("row is %d cells, want at most 40: %q", Width(row), row)
	}
	if !strings.HasPrefix(row, "…") {
		t.Errorf("a path is cut at the head: %q", row)
	}
	if h := narrow.Header(42); len(h) != 2 || !strings.Contains(h[0], "Name") {
		t.Errorf("header = %q", h)
	}
}

func testForm() Form {
	return NewForm("New key",
		ChoiceField("algo", "Algorithm", []string{"ed25519", "rsa"}, 0),
		TextField("bits", "Bit size", "4096", ""),
		TextField("name", "File name", "", "id_ed25519"),
		PasswordField("pass", "Passphrase", ""),
		ToggleField("empty", "Empty passphrase", "allow", false),
		InfoField("preview", "will create", "~/.ssh/id_ed25519"),
		Button("go", "Generate key"),
	).SetSize(80, 20)
}

// The contract's form keys: tab, shift+tab, ↑/↓ and enter move between fields
// without wrapping, ←/→ and space change a choice or a toggle, enter on the
// button submits, esc cancels.
func TestForm_Keys(t *testing.T) {
	f := testForm()
	send := func(key string) FormEvent {
		t.Helper()
		var ev FormEvent
		f, ev, _ = f.Update(press(key))
		return ev
	}
	if f.Focused() != "algo" {
		t.Fatalf("focus starts on %q", f.Focused())
	}
	send("up")
	if f.Focused() != "algo" {
		t.Error("up on the first field stays there")
	}
	if send("right"); f.Value("algo") != "rsa" || f.Choice("algo") != 1 {
		t.Errorf("right picks the next choice: %q", f.Value("algo"))
	}
	send("right")
	if f.Value("algo") != "ed25519" {
		t.Error("choices cycle")
	}
	send("tab")
	send("down")
	if f.Focused() != "name" {
		t.Fatalf("tab, down: focus on %q", f.Focused())
	}
	send("backspace")
	if send("x") != FormEdit || f.Value("name") != "id_ed2551x" {
		t.Errorf("typing edits the text: %q", f.Value("name"))
	}
	send("enter")
	send("s")
	if f.Value("pass") != "s" {
		t.Error("enter moves on to the passphrase")
	}
	send("tab")
	if send("space"); !f.On("empty") {
		t.Error("space toggles")
	}
	send("tab")
	if f.Focused() != "go" {
		t.Fatalf("the info row takes no focus: focus on %q", f.Focused())
	}
	send("tab")
	if f.Focused() != "go" {
		t.Error("tab on the last field stays there")
	}
	if send("enter") != FormSubmit {
		t.Error("enter on the button submits")
	}
	send("shift+tab")
	if f.Focused() != "empty" {
		t.Errorf("shift+tab goes back: %q", f.Focused())
	}
	if send("esc") != FormCancel {
		t.Error("esc cancels")
	}
	if f = f.ClearSecrets(); f.Value("pass") != "" {
		t.Error("ClearSecrets empties the password fields")
	}
}

func TestForm_ErrorsAndHiddenFields(t *testing.T) {
	f := testForm().Show("bits", false)
	f, _, _ = f.Update(press("tab"))
	if f.Focused() != "name" {
		t.Fatalf("a hidden field is skipped: focus on %q", f.Focused())
	}
	if strings.Contains(f.View(), "Bit size") {
		t.Error("a hidden field is not drawn")
	}
	f = f.SetError("pass", "passphrases do not match")
	if f.Focused() != "pass" || !strings.Contains(f.View(), "✗ passphrases do not match") {
		t.Fatalf("an error moves the focus and shows under the field: %q", f.Focused())
	}
	f, _, _ = f.Update(press("x"))
	if f.Error("pass") != "" {
		t.Error("editing the field clears its error")
	}
	f = f.SetWarning("pass", "press enter again").ClearErrors()
	if f.Error("pass") != "" {
		t.Error("ClearErrors")
	}
}

// A form taller than the screen scrolls so the field with the focus shows,
// and no line is wider than the form.
func TestForm_ViewFits(t *testing.T) {
	f := testForm().SetSize(200, 5)
	for range 7 {
		f, _, _ = f.Update(press("tab"))
	}
	lines := strings.Split(f.View(), "\n")
	if len(lines) != 5 {
		t.Fatalf("view is %d lines, want 5", len(lines))
	}
	if !strings.Contains(strings.Join(lines, "\n"), "Generate key") {
		t.Error("the focused button scrolled out of view")
	}
	for _, l := range strings.Split(testForm().SetSize(200, 30).View(), "\n") {
		if Width(l) > FormMaxWidth {
			t.Errorf("line is %d cells, the form is capped at %d: %q", Width(l), FormMaxWidth, l)
		}
	}
}

func TestForm_TagsAndArea(t *testing.T) {
	f := NewForm("Edit", TagsField("tags", "Tags", []string{"work", "git"}, []string{"git"}),
		AreaField("note", "Note", "", "line one"), Button("save", "Save")).SetSize(80, 20)
	f, _, _ = f.Update(press("space"))
	if got := f.Tags("tags"); len(got) != 2 {
		t.Errorf("space on work picks it: %v", got)
	}
	f, _, _ = f.Update(press("down"))
	if f.Focused() != "note" {
		t.Fatalf("down leaves the tags: %q", f.Focused())
	}
	f, _, _ = f.Update(press("enter"))
	f, _, _ = f.Update(press("x"))
	if f.Value("note") != "line one\nx" {
		t.Errorf("enter in a note starts a new line: %q", f.Value("note"))
	}
	f, _, _ = f.Update(press("down"))
	if f.Focused() != "save" {
		t.Error("down on the last line leaves the note")
	}
}

func TestHints_FitAndKeepHelp(t *testing.T) {
	bs := []string{"move", "open", "filter", "new key", "import"}
	var bindings = ListKeys()[:1]
	for _, d := range bs[1:] {
		bindings = append(bindings, KeyOpen.Bind(d))
	}
	keep := KeyHelp.Bind("keys")
	wide := Hints(bindings, ListKeys()[:0], 200)
	if !strings.Contains(wide, "  ·  ") {
		t.Errorf("wide line keeps the wide spacing: %q", wide)
	}
	for _, w := range []int{80, 40, 20, 8} {
		got := Hints(bindings, []key.Binding{keep}, w)
		if Width(got) > w {
			t.Errorf("hints at %d are %d cells: %q", w, Width(got), got)
		}
		if w >= 20 && !strings.HasSuffix(got, "? keys") {
			t.Errorf("the ? stays at %d: %q", w, got)
		}
	}
	disabled := KeyAgent.Bind("agent")
	disabled.SetEnabled(false)
	if strings.Contains(Hints(append(bindings, disabled), nil, 200), "agent") {
		t.Error("a disabled binding is not shown")
	}
}

func TestHelp_TwoColumns(t *testing.T) {
	lines := Help([]HelpSection{{Title: "Keys", Keys: ListKeys()}}, 60)
	if len(lines) != 3 || !strings.Contains(lines[0], "Keys") {
		t.Fatalf("Help = %q", lines)
	}
	for _, l := range lines {
		if Width(l) > 60 {
			t.Errorf("help line is %d cells: %q", Width(l), l)
		}
	}
}

func TestSectionAndBadges(t *testing.T) {
	if w := Width(Section("Metadata", 60)); w != 60-RightMargin {
		t.Errorf("Section is %d cells, want %d", w, 60-RightMargin)
	}
	for _, tone := range []Tone{ToneOK, ToneInfo, ToneWarning, ToneDanger} {
		if w := Width(Badge(tone, "CRITICAL")); w != BadgeWidth {
			t.Errorf("badge %d is %d cells, want %d", tone, w, BadgeWidth)
		}
	}
	l, r := SplitWidths(140)
	if l+r+3 != 140 {
		t.Errorf("split %d+%d+3 != 140", l, r)
	}
	if got := Split([]string{"a"}, []string{"b", "c"}, 4); len(got) != 2 || !strings.HasPrefix(got[0], "a   ") {
		t.Errorf("Split = %q", got)
	}
}

// A styled cell inside the selected row ends with a reset; the selection
// fill must start again after it instead of stopping there.
func TestRow_FillSurvivesStyledCells(t *testing.T) {
	open, _, _ := strings.Cut(selStyle.Render("\x00"), "\x00")
	if open == "" {
		t.Skip("no colour profile under go test: the fill is not drawn at all")
	}
	row := Row("name  "+Faint("dim")+"  rest", 40, true)
	if !strings.Contains(row, sgrReset+open) {
		t.Errorf("no fill after the styled cell: %q", row)
	}
}

// The reversed row of a Terminal theme must not swap a badge's colours, padding
// included: the badge is one span and turns the reverse video off first.
func TestRow_BadgeKeepsItsColoursInAReversedRow(t *testing.T) {
	profile, theme := lipgloss.ColorProfile(), current
	t.Cleanup(func() {
		lipgloss.SetColorProfile(profile)
		SetTheme(theme)
	})
	lipgloss.SetColorProfile(0) // termenv.TrueColor, termenv is only an indirect dependency
	SetTheme(HighContrastTheme)

	badge := Badge(ToneDanger, "CRITICAL")
	if !strings.HasPrefix(badge, badgeStart) || strings.Count(badge, sgrReset) != 1 {
		t.Errorf("badge is not one span after %q: %q", badgeStart, badge)
	}
	if row := Row(badge+"  id_rsa", 40, true); !strings.Contains(row, badge) {
		t.Errorf("the row changes the badge: %q", row)
	}
	if Width(badge) != BadgeWidth {
		t.Errorf("badge is %d cells wide, want %d", Width(badge), BadgeWidth)
	}
}

func TestWantsSplit(t *testing.T) {
	if WantsSplit(SplitMin-3) || !WantsSplit(SplitMin-2) {
		t.Error("the pane appears at a terminal SplitMin wide, whose body is 2 narrower")
	}
}

// Picked tags wrap inside the value column instead of running into the margin.
func TestForm_TagsWrap(t *testing.T) {
	tags := []string{"work", "personal", "server", "deploy", "git", "backup", "infra", "ci"}
	f := NewForm("Edit", TagsField("tags", "Tags", tags, tags), Button("save", "Save")).SetSize(80, 20)
	lines := strings.Split(f.View(), "\n")
	tagLines := 0
	for _, l := range lines {
		if strings.Contains(l, "[") {
			tagLines++
		}
		if Width(l) > 80-RightMargin {
			t.Errorf("line is %d cells, past the margin: %q", Width(l), l)
		}
	}
	if tagLines < 2 {
		t.Errorf("eight picked tags at 80 columns should take two lines:\n%s", f.View())
	}
}

// The button is a pill, its label padded by one cell on each side, with no
// brackets around it.
func TestForm_ButtonIsAPill(t *testing.T) {
	f := NewForm("New key", TextField("name", "File name", "", ""), Button("go", "Generate key")).SetSize(80, 20)
	for _, focus := range []string{"name", "go"} {
		view := f.Focus(focus).View()
		if strings.Contains(view, "[") || !strings.Contains(view, " Generate key ") {
			t.Errorf("focus %s: button should read \" Generate key \" without brackets:\n%s", focus, view)
		}
		if focus == "go" && strings.Contains(view[strings.LastIndex(view, "\n"):], "▎") {
			t.Errorf("the focused button has no accent bar, its fill shows the focus:\n%s", view)
		}
	}
	centred := NewForm("Unlock", Button("go", "Unlock")).CenterButton().SetSize(56, 0).View()
	last := centred[strings.LastIndex(centred, "\n")+1:]
	if pad := len(last) - len(strings.TrimLeft(last, " ")); pad < 20 {
		t.Errorf("a centred button starts %d cells in, want about the middle of 56: %q", pad, last)
	}
}

// A note takes as many lines as one types; the area shows four and scrolls.
func TestForm_AreaTakesManyLines(t *testing.T) {
	f := NewForm("Edit", AreaField("note", "Note", "", strings.Repeat("line\n", 11)+"line"), Button("save", "Save")).SetSize(80, 30)
	f = f.Focus("note")
	f, _, _ = f.Update(press("ctrl+end"))
	before := strings.Count(f.Value("note"), "\n")
	f, _, _ = f.Update(press("enter"))
	if got := strings.Count(f.Value("note"), "\n"); got != before+1 {
		t.Fatalf("enter on line %d added no line: %d newlines", before+1, got)
	}
}

// The help lines up its second column across sections and falls back to one
// column when two do not fit; nothing runs past the margin or gets cut.
func TestHelp_Columns(t *testing.T) {
	sections := []HelpSection{
		{Title: "Keys on Audit", Keys: []key.Binding{KeyCopy.Bind("copy path"), KeyDelete.Bind("remove"), KeyFilter.Bind("filter")}},
		{Title: "Everywhere", Keys: []key.Binding{KeyTabs.Bind("next / previous screen"), KeyJump.Bind("go to screen"), KeyHelp.Bind("this help"), KeyQuit.Bind("quit")}},
	}
	at := func(lines []string, word, mark string) int {
		for _, l := range lines {
			if p := ansi.Strip(l); strings.Contains(p, word) {
				return Width(p[:strings.Index(p, mark)])
			}
		}
		return -1
	}
	for _, width := range []int{78, 100, 138, 218} {
		lines := Help(sections, width)
		for _, l := range lines {
			if Width(l) > width-RightMargin || strings.Contains(ansi.Strip(l), "…") {
				t.Errorf("width %d: %q (%d cells)", width, l, Width(l))
			}
		}
		if a, b := at(lines, "filter", "/"), at(lines, "this help", "?"); a != b || a < 0 {
			t.Errorf("width %d: the second column starts at %d in one section and %d in the other", width, a, b)
		}
	}
	narrow := []HelpSection{{Title: "Keys", Keys: []key.Binding{
		KeyCopy.Bind("copy the public key of the selected key to the clipboard"), KeyDelete.Bind("delete the key files after asking"),
		KeyAdd.Bind("generate a new key"), KeyImport.Bind("import a key from a file")}}}
	if got := len(Help(narrow, 78)); got != 1+4 {
		t.Errorf("descriptions too long for two columns put every key on its own line: %d lines", got)
	}
}

// A long message under a field wraps in the value column, keeping its end.
func TestForm_LongFieldErrorWraps(t *testing.T) {
	msg := "identities is not a keyword ssh knows; check the spelling or the ssh_config man page for the right one"
	f := NewForm("New parameter", TextField("key", "Key", "", "identities"), Button("go", "Add")).SetSize(80, 30)
	f = f.SetWarning("key", msg)
	view := ansi.Strip(f.View())
	if !strings.Contains(view, "right one") || strings.Contains(view, "keywor…") {
		t.Fatalf("the warning must wrap, not be cut:\n%s", view)
	}
	for _, l := range strings.Split(view, "\n") {
		if Width(l) > 80-RightMargin {
			t.Errorf("%q is %d cells", l, Width(l))
		}
	}
}

// Away from the cursor a chosen value, a toggle that is on and a picked tag
// read as plain values: accent marks only the focused field.
func TestForm_AccentOnlyUnderTheCursor(t *testing.T) {
	// 0 is termenv's TrueColor; naming it would make termenv a direct dependency.
	prev := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(0)
	defer lipgloss.SetColorProfile(prev)
	if ansi.Strip(accentStyle.Render("x")) == accentStyle.Render("x") {
		t.Fatal("the colour profile did not take")
	}
	f := NewForm("Edit",
		TextField("name", "Name", "", "n"),
		ChoiceField("algo", "Algorithm", []string{"ed25519", "rsa"}, 0),
		ToggleField("empty", "Empty", "allow", true),
		TagsField("tags", "Tags", []string{"work", "git"}, []string{"work"}),
		Button("go", "Save")).SetSize(80, 30)
	view := f.Focus("name").View()
	for _, s := range []string{accentStyle.Render("ed25519"), accentStyle.Render("[x]"), accentStyle.Render("[work]")} {
		if strings.Contains(view, s) {
			t.Errorf("%q is accented away from the cursor", ansi.Strip(s))
		}
	}
}

// main makes the warning sign "!" on Windows; every warning icon follows it.
func TestWarnSign(t *testing.T) {
	defer func(s string) { WarnSign = s }(WarnSign)
	WarnSign = "!"
	form := NewForm("Rotate key", TextField("pass", "Passphrase", "", "")).SetWarning("pass", "the key will be unencrypted")
	for name, s := range map[string]string{
		"badge": Badge(ToneWarning, "WARNING"),
		"mark":  Mark(ToneWarning),
		"form":  form.View(),
	} {
		if strings.Contains(s, "⚠") || !strings.Contains(s, "!") {
			t.Errorf("%s: %q", name, s)
		}
	}
}
