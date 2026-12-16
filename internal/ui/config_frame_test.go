package ui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// Every mode of the Config tab fits the frame at every size.
func TestConfig_FitsTheFrame(t *testing.T) {
	keysTo, then, typeText := stepKeys, stepThen, stepType
	cfg := stepGoTo(ScreenConfig)
	long := strings.Repeat("a-long-host-pattern-", 8)
	clearValue := keysTo(strings.Fields(strings.Repeat("backspace ", 40))...)
	unsaved := func(t *testing.T, m Model) Model {
		m.cfg.Modified = true
		return m
	}
	toRoot := func(msg any) frameStep {
		return func(t *testing.T, m Model) Model {
			next, cmd := m.Update(msg)
			return applyUI(next.(Model), cmd)
		}
	}
	global := func(t *testing.T, m Model) Model {
		m.cfg.Global.Tokens = append(m.cfg.Global.Tokens, config.Token{Type: config.PARAM, Key: "StrictHostKeyChecking", Sep: " ", Value: "no"})
		m.cfgEditor = m.cfgEditor.validated()
		return m.propagateSize()
	}
	manyParams := func(t *testing.T, m Model) Model {
		for i := range 60 {
			config.AddParam(&m.cfg.Blocks[0], "SetEnv", fmt.Sprintf("VAR%02d=1", i))
		}
		return m.propagateSize()
	}
	noConfig := func(t *testing.T, m Model) Model {
		m.cfg = nil
		return m.refreshAll()
	}

	checkFrameModes(t, []frameMode{
		{"hosts", cfg},
		{"hosts unsaved", then(cfg, unsaved, keysTo("down"))},
		{"hosts with a global finding", then(cfg, global)},
		{"params", then(cfg, keysTo("enter"))},
		{"params on a finding", then(cfg, keysTo("enter", "down"))},
		{"filter", then(cfg, keysTo("/", "s"))},
		{"filter long", then(cfg, keysTo("/"), typeText(long))},
		{"filter matching nothing", then(cfg, keysTo("/"), typeText("nothing"), keysTo("enter"))},
		{"add host", then(cfg, keysTo("a"), typeText(long))},
		{"add host at the end", then(cfg, keysTo("G", "a"))},
		{"rename", then(cfg, keysTo("r"), typeText(long))},
		{"duplicate", then(cfg, keysTo("C"))},
		{"edit", then(cfg, keysTo("enter", "e"), typeText(long))},
		{"edit with an error", then(cfg, keysTo("enter", "e"), clearValue, keysTo("enter"))},
		{"add param", then(cfg, keysTo("enter", "a"))},
		{"add param with an error", then(cfg, keysTo("enter", "a"), typeText("Port"), keysTo("enter"),
			typeText("99999"), keysTo("enter", "enter"))},
		{"add param unknown key", then(cfg, keysTo("enter", "a"), typeText("Foobar"), keysTo("enter"))},
		{"delete question", then(cfg, keysTo("d"))},
		{"delete param question", then(cfg, keysTo("enter", "d"))},
		{"overwrite question", then(cfg, unsaved, func(t *testing.T, m Model) Model {
			return toRoot(configWrittenMsg{cfg: m.cfg, err: config.ErrChangedOnDisk})(t, m)
		})},
		{"save question", then(cfg, unsaved, keysTo("s"))},
		{"params scrolled", then(cfg, manyParams, keysTo("enter", "G"))},
		{"saving", then(cfg, toRoot(busyMsg{label: "saving the config", token: 1}))},
		{"no config", then(cfg, noConfig)},
		{"help", then(cfg, keysTo("?"))},
	})
}

// configLines renders the editor and returns its lines without styling.
func configLines(m configModel) []string {
	return strings.Split(stripANSI(m.view()), "\n")
}

// The key column is as wide as the longest key of the block, so a long key
// does not push its value out of line with the others; when the pane is too
// narrow for it the key is cut instead.
func TestConfig_KeyColumnFollowsTheLongestKey(t *testing.T) {
	const raw = "Host a\n    User x\n    PubkeyAcceptedAlgorithms ssh-ed25519\n    StrictHostKeyChecking yes\n\nHost b\n    User y\n"
	for _, width := range []int{78, 138, 218} {
		m := editorFor(t, raw)
		m = sized(m, width, 20)
		m, _ = m.update(k("enter"))
		var cols []int
		for _, l := range configLines(m) {
			for _, v := range []string{" x", " ssh-ed25519", " yes"} {
				if strings.HasSuffix(strings.TrimRight(l, " "), v) {
					cols = append(cols, len([]rune(strings.TrimRight(l, " ")))-len(v))
				}
			}
		}
		if len(cols) != 3 || cols[0] != cols[1] || cols[1] != cols[2] {
			t.Errorf("width %d: values start at columns %v, want one column\n%s", width, cols, strings.Join(configLines(m), "\n"))
		}
		keyW, _ := m.paramColumns(m.paramsWidth())
		if width >= 138 && keyW != len("PubkeyAcceptedAlgorithms") {
			t.Errorf("width %d: key column %d, want the longest key", width, keyW)
		}
		if width == 78 && !strings.Contains(strings.Join(configLines(m), "\n"), "…") {
			t.Errorf("width %d: the long key should be cut", width)
		}

		m, _ = m.update(k("esc"))
		m, _ = m.update(k("down"))
		if keyW, _ := m.paramColumns(m.paramsWidth()); keyW != 4 {
			t.Errorf("width %d: a block with only User has a key column of %d", width, keyW)
		}
	}
}

// Text keeps the right margin, a cut comment line included; only the
// selection fill reaches the edge.
func TestConfig_RightMargin(t *testing.T) {
	long := strings.Repeat("word ", 60)
	m := editorFor(t, "Host a\n    # "+long+"\n    User "+long+"\n")
	for _, keys := range [][]string{nil, {"enter"}, {"down"}} {
		for _, key := range keys {
			m, _ = m.update(k(key))
		}
		for _, l := range configLines(m) {
			if w := kit.Width(strings.TrimRight(l, " ")); w > m.width-kit.RightMargin {
				t.Errorf("after %v a line ends at column %d of %d:\n%q", keys, w, m.width, l)
			}
		}
	}
}

// The summary in the header carries the file, unsaved and the finding counts,
// shortened to the room the header leaves.
func TestConfig_SummaryFitsTheHeader(t *testing.T) {
	m := editorFor(t, "Host a\n    IdentityFile /nonexistent/key\n\nHost b\n    Port 0\n")
	m.cfg.Modified = true
	cases := []struct {
		width int
		want  string
	}{
		{78, "unsaved ✗1"},
		{86, "unsaved ✗1 ⚠1"},
		{98, "unsaved · ✗ 1 · ⚠ 1"},
		{138, "/ssh/config · unsaved · ✗ 1 · ⚠ 1"},
		{218, "/ssh/config · unsaved · ✗ 1 · ⚠ 1"},
	}
	for _, tc := range cases {
		m = sized(m, tc.width, 20)
		got := stripANSI(m.summary())
		if got != tc.want {
			t.Errorf("width %d: summary %q, want %q", tc.width, got, tc.want)
		}
		if w := kit.Width(got); w > summaryRoom(tc.width) {
			t.Errorf("width %d: summary is %d wide, the header has %d", tc.width, w, summaryRoom(tc.width))
		}
	}
	m.cfg.Modified = false
	if got := stripANSI(sized(m, 78, 20).summary()); got != "✗ 1 · ⚠ 1" {
		t.Errorf("saved config at 80 columns: %q", got)
	}
}

// The summary the editor picks always shows in the header: summaryRoom
// agrees with header() about the room there is.
func TestConfig_SummaryShowsInTheHeader(t *testing.T) {
	for _, width := range []int{80, 82, 86, 100, 140, 220} {
		m := crowdedModel(t)
		next, _ := m.Update(tea.WindowSizeMsg{Width: width, Height: 30})
		m, _ = next.(Model).navigate(navigateMsg{to: ScreenConfig})
		m.cfg.Modified = true
		sum := stripANSI(m.top().summary())
		if sum == "" {
			t.Errorf("width %d: no summary", width)
		}
		if header := stripANSI(m.header()[0]); !strings.Contains(header, sum) {
			t.Errorf("width %d: summary %q is not in the header %q", width, sum, header)
		}
	}
}

// Questions name what they are about.
func TestConfig_QuestionsNameTheirSubject(t *testing.T) {
	base := editorFor(t, "Host work\n    HostName 10.0.0.5\n\nHost work\n    HostName 10.0.0.6\n\nMatch user git\n    User x\n")
	for _, tc := range []struct {
		keys []string
		want string
	}{
		{[]string{"d"}, "delete host work (10.0.0.5)?"},
		{[]string{"down", "d"}, "delete host work (10.0.0.6)?"},
		{[]string{"G", "d"}, "delete Match user git?"},
		{[]string{"G", "enter", "d"}, "delete User x?"},
	} {
		m := base
		var cmd tea.Cmd
		for _, key := range tc.keys {
			m, cmd = m.update(k(key))
		}
		if ask, ok := runCmd(cmd).(confirmMsg); !ok || ask.question != tc.want {
			t.Errorf("after %v: %#v, want %q", tc.keys, runCmd(cmd), tc.want)
		}
	}
}

// A pane that scrolls ends in the list footer: an empty line, then which rows
// show. One that shows everything has none.
func TestConfig_ListFooter(t *testing.T) {
	var raw strings.Builder
	for i := range 40 {
		fmt.Fprintf(&raw, "Host h%02d\n    User u\n\n", i)
	}
	m := sized(editorFor(t, raw.String()), 100, 20)
	lines := configLines(m)
	if len(lines) != 20 {
		t.Fatalf("view has %d lines, want the body's 20", len(lines))
	}
	left, _ := m.paneWidths()
	last := []rune(lines[len(lines)-1])
	if got := strings.TrimSpace(string(last[:left])); got != "1–16 of 40" {
		t.Errorf("last line of the Hosts pane = %q, want the indicator", got)
	}
	if got := strings.TrimSpace(string([]rune(lines[len(lines)-2])[:left])); got != "" {
		t.Errorf("the line above the indicator = %q, want it empty", got)
	}
	if strings.Contains(strings.Join(lines, "\n"), "of 1") {
		t.Error("the Parameters pane shows every line and needs no footer")
	}
}

// Wide characters (two cells each) stay inside the frame: a value followed by
// a trailing comment, a value and a host name longer than their columns, and
// the same value open for editing.
func TestConfig_WideTextFits(t *testing.T) {
	wide := strings.Repeat("密钥部署服务器生产环境", 6)
	for name, raw := range map[string]string{
		"value then comment": "Host 密钥部署\n    HostName 密钥部署服务器生产环境主机 # " + strings.Repeat("comment ", 20) + "\n",
		"long value":         "Host " + wide + "\n    HostName " + wide + "\n    User 🔑" + wide + "\n",
	} {
		for _, width := range []int{78, 98, 138} {
			m := sized(editorFor(t, raw), width, 20)
			for _, keys := range [][]string{nil, {"enter"}, {"e"}, {"esc", "down", "e", "x"}, {"esc", "esc", "r"}} {
				for _, key := range keys {
					m, _ = m.update(k(key))
				}
				for _, l := range strings.Split(m.view(), "\n") {
					if w := kit.Width(l); w > width {
						t.Errorf("%s, width %d after %v: a line is %d cells: %q", name, width, keys, w, stripANSI(l))
					}
				}
			}
		}
	}
}
