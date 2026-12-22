package ui

// Every y/n question: it answers only to its keys, and its start and its
// warning stay readable whatever it quotes.

import (
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// edgeQuestion is a mode that ends in a question, and the words at its end that
// say what answering yes costs.
type edgeQuestion struct {
	name string
	do   edgeStep
	tail []string
}

func edgeQuestions() []edgeQuestion {
	return []edgeQuestion{
		{"delete key", edgeOn(ScreenKeys, "d"), []string{"cannot be undone"}},
		{"restore backup", edgeOn(ScreenBackup, "r"), []string{"cannot be undone"}},
		{"restore backup with unsaved config", edgeThen(edgeOn(ScreenConfig), edgeUnsaved, edgeOn(ScreenBackup, "r")),
			[]string{"cannot be undone", "Unsaved changes in the config editor will be lost"}},
		{"delete backup", edgeOn(ScreenBackup, "d"), []string{"cannot be undone"}},
		{"remove leftover", edgeThen(edgeOn(ScreenAudit, "/"), edgeTyped("leftover"), edgeOn(ScreenAudit, "enter", "d")),
			[]string{"cannot be undone"}},
		{"forget host", edgeOn(ScreenKnownHosts, "d"), []string{"?"}},
		{"delete host", edgeOn(ScreenConfig, "d"), []string{"?"}},
		{"quit with unsaved config", edgeThen(edgeOn(ScreenConfig), edgeUnsaved, edgeOn(ScreenConfig, "q")),
			[]string{"saving them?"}},
	}
}

// edgeAllQuestions adds the ones that have no warning at their end.
func edgeAllQuestions() []edgeQuestion {
	return append(edgeQuestions(),
		edgeQuestion{name: "delete param", do: edgeOn(ScreenConfig, "down", "enter", "d")},
		edgeQuestion{name: "save config", do: edgeThen(edgeOn(ScreenConfig), edgeUnsaved, edgeOn(ScreenConfig, "s"))},
		edgeQuestion{name: "back up with unsaved config",
			do: edgeThen(edgeOn(ScreenConfig), edgeUnsaved, edgeOn(ScreenBackup, "a"))},
	)
}

// edgePathsIn rewrites the paths the screens show to be under dir, without
// touching the disk.
func edgePathsIn(m Model, dir string) Model {
	move := func(p string) string {
		if p == "" {
			return ""
		}
		return dir + "/" + filepath.Base(p)
	}
	m.sshDir = dir
	for i := range m.keys {
		m.keys[i].PrivateKeyPath = move(m.keys[i].PrivateKeyPath)
		m.keys[i].PublicKeyPath = move(m.keys[i].PublicKeyPath)
		m.keys[i].UnparsedPrivatePath = move(m.keys[i].UnparsedPrivatePath)
	}
	for i := range m.report.Results {
		m.report.Results[i].KeyPath = move(m.report.Results[i].KeyPath)
	}
	return m.refreshAll()
}

// edgeOtherKeys is one of every kind of press that answers nothing: no y, n,
// esc or ctrl+c.
func edgeOtherKeys() []tea.KeyMsg {
	var out []tea.KeyMsg
	for _, r := range "abcdefghijklmopqrstuvwxzABCDEFGHIJKLMOPQRSTUVWXZ0123456789/?.,;:!-=[]" {
		out = append(out, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	for _, s := range []string{"enter", "tab", "shift+tab", "space", "backspace", "delete", "up", "down",
		"left", "right", "home", "end", "pgup", "pgdown", "ctrl+u", "ctrl+d", "ctrl+a", "ctrl+w", "ctrl+z",
		"ctrl+l", "f1", "insert"} {
		out = append(out, edgeKeyMsg(s))
	}
	return append(out,
		edgePaste("y"),
		tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y"), Alt: true},
		tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("yes")})
}

func TestEdge_QuestionsIgnoreOtherKeys(t *testing.T) {
	w := edgeStandard(t)
	for _, q := range edgeAllQuestions() {
		m := q.do(t, w.open(t, 80, 24, nil))
		if m.confirm == nil {
			t.Errorf("%s: no question was asked", q.name)
			continue
		}
		before := m.View()
		for _, key := range edgeOtherKeys() {
			next, cmd := m.Update(key)
			m = next.(Model)
			if cmd != nil || m.confirm == nil || m.View() != before {
				t.Errorf("%s: %q did something while the question was open", q.name, key.String())
				break
			}
		}
		m = edgeResize(edgeResize(m, 60, 20), 80, 24)
		if m.confirm == nil || m.View() != before {
			t.Errorf("%s: the question did not survive a resize through a too small window", q.name)
		}
		next, _ := m.Update(k("n"))
		if next.(Model).confirm != nil {
			t.Errorf("%s: n did not answer", q.name)
		}
	}
}

func TestEdge_QuestionsAtEveryPathLength(t *testing.T) {
	w := edgeStandard(t)
	for _, q := range edgeAllQuestions() {
		for l := 12; l <= 400; l += 13 {
			dir := "/home/me/" + strings.Repeat("d", l-9)
			m := q.do(t, edgePathsIn(w.open(t, 80, 24, nil), dir))
			if m.confirm == nil {
				t.Errorf("%s: no question at length %d", q.name, l)
				break
			}
			text, asked := edgeSqueeze(edgeText(m)), edgeSqueeze(m.confirm.question)
			lost := ""
			for _, want := range append([]string{asked[:min(12, len(asked))], asked[max(len(asked)-20, 0):]}, q.tail...) {
				if !strings.Contains(text, edgeSqueeze(want)) {
					lost = want
				}
			}
			if lost != "" {
				t.Errorf("%s: %q is lost at SSH dir length %d", q.name, lost, l)
				break
			}
		}
	}
}

// edgeAssertTails asks every question not named in skip and checks its end.
func edgeAssertTails(t *testing.T, what string, open func() Model, skip ...string) {
	t.Helper()
next:
	for _, q := range edgeQuestions() {
		for _, name := range skip {
			if q.name == name {
				continue next
			}
		}
		m := q.do(t, open())
		if m.confirm == nil {
			t.Errorf("%s, %s: no question was asked", what, q.name)
			continue
		}
		edgeAssertFrame(t, m, 80, 24, what+" "+q.name)
		for _, want := range q.tail {
			if !strings.Contains(edgeSqueeze(edgeText(m)), edgeSqueeze(want)) {
				t.Errorf("%s, %s: %q is not on screen:\n%s", what, q.name, want, strings.Join(edgePlain(m), "\n"))
				break
			}
		}
	}
}

func TestEdge_QuestionsAboutLongNames(t *testing.T) {
	w := edgeNewWorld(t, "")
	w.key(t, "aaa_"+strings.Repeat("n", 200), "c")
	w.write(t, "config", "Host "+strings.Repeat("p", 400)+"\n    User x\n")
	w.write(t, "known_hosts", strings.Repeat("h", 400)+".example "+edgeHostKey+"\n")
	if err := writeDummyBackups(w.vaultDir+"/backups", strings.Repeat("b", 200)+".tar.age"); err != nil {
		t.Fatal(err)
	}
	// There is no leftover here, and the unsaved config questions quote no name.
	edgeAssertTails(t, "long names", func() Model { return w.open(t, 80, 24, nil) },
		"remove leftover", "restore backup with unsaved config", "quit with unsaved config")
}

func TestEdge_QuestionsAboutWideNames(t *testing.T) {
	for _, v := range edgeVariants() {
		w, meta := edgeContentWorld(t, v.text)
		edgeAssertTails(t, v.name, func() Model { return edgePathsIn(w.open(t, 80, 24, meta), "/home/me/.ssh") })
	}
}

// Below 80x24 a question waits behind the notice: no key answers it unseen, and
// it is back as it was once the window is large enough.
func TestEdge_TooSmallHidesTheQuestion(t *testing.T) {
	w := edgeStandard(t)
	for _, q := range edgeQuestions() {
		base := q.do(t, edgePathsIn(w.open(t, 80, 24, nil), "/home/me/.ssh"))
		before := base.View()
		for _, size := range [][2]int{{79, 23}, {60, 20}, {40, 12}, {80, 8}, {60, 8}, {40, 8}, {30, 10}} {
			m := edgeResize(base, size[0], size[1])
			for _, key := range []string{"y", "n", "esc", "q", "enter"} {
				if next, cmd := m.Update(k(key)); cmd != nil || next.(Model).confirm == nil {
					t.Errorf("%s at %dx%d: %s acted on the hidden question", q.name, size[0], size[1], key)
				}
			}
			if m = edgeResize(m, 80, 24); m.View() != before {
				t.Errorf("%s at %dx%d: the question did not come back as it was", q.name, size[0], size[1])
			}
		}
	}
}
