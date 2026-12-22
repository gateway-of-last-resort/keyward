package ui

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

func sizedAudit(w, h int, results ...audit.AuditResult) auditModel {
	return newAuditModel(audit.AuditReport{Results: results}).setSize(w, h).(auditModel)
}

func finding(path string, severity audit.Severity, message string) audit.AuditResult {
	return audit.AuditResult{KeyPath: path, Severity: severity, Message: message}
}

func selectedMessage(t *testing.T, m auditModel) string {
	t.Helper()
	r, ok := m.selected()
	if !ok {
		t.Fatal("nothing is selected")
	}
	return r.Message
}

// Each finding names its file, so findings with the same message on different
// keys can be told apart, and the selected one shows the whole path.
func TestAudit_ShowsTheFileOfEachFinding(t *testing.T) {
	m := sizedAudit(80, 17,
		finding("/home/u/.ssh/id_a", audit.Critical, "Private key must have passphrase"),
		finding("/home/u/.ssh/id_b", audit.Critical, "Private key must have passphrase"),
		finding("", audit.Info, "ssh-agent not running"),
	)

	view := m.view()
	for _, want := range []string{"id_a", "id_b", "file  /home/u/.ssh/id_a"} {
		if !strings.Contains(view, want) {
			t.Errorf("view lacks %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "file  /home/u/.ssh/id_b") {
		t.Errorf("only the selected finding shows its path:\n%s", view)
	}

	m, _ = m.update(k("down"))
	m, _ = m.update(k("down"))
	if view := m.view(); !strings.Contains(view, "file  -") || !strings.Contains(view, "fix   -") {
		t.Errorf("a missing file and fix show as -:\n%s", view)
	}
	_, cmd := m.update(k("c"))
	if cmd == nil {
		t.Fatal("c on a finding without a file should explain why nothing was copied")
	}
	if msg, ok := cmd().(statusMsg); !ok || msg.level != statusNotice {
		t.Errorf("c on a finding without a file: got %#v, want a notice", cmd())
	}
}

// A finding about a config line shows the line next to the file name, and c
// still copies a path that opens.
func TestAudit_ShowsTheLineOfAConfigFinding(t *testing.T) {
	r := finding("/home/u/.ssh/config", audit.Warning, "ForwardAgent is enabled for Host web")
	r.Line = 14
	for width, wants := range map[int][]string{
		80:  {"config:14  ForwardAgent is enabled for Host web", "file  /home/u/.ssh/config:14"},
		160: {"config:14  ForwardAgent is enabled for Host web", "── config:14", "/home/u/.ssh/config:14"},
	} {
		view := sizedAudit(width, 24, r).view()
		for _, want := range wants {
			if !strings.Contains(view, want) {
				t.Errorf("width %d: view lacks %q:\n%s", width, want, view)
			}
		}
	}

	_, cmd := sizedAudit(80, 24, r).update(k("c"))
	if cmd == nil {
		t.Fatal("c copied nothing")
	}
	if msg, ok := cmd().(copyMsg); !ok || msg.text != r.KeyPath {
		t.Errorf("c copies %#v, want %q", cmd(), r.KeyPath)
	}
}

func TestAudit_MostSevereFirst(t *testing.T) {
	m := sizedAudit(80, 17,
		finding("", audit.Info, "info"),
		finding("", audit.Critical, "first critical"),
		finding("", audit.Warning, "warning"),
		finding("", audit.Critical, "second critical"),
	)
	var got []string
	for _, r := range m.items {
		got = append(got, r.Message)
	}
	if want := "first critical,second critical,warning,info"; strings.Join(got, ",") != want {
		t.Errorf("order = %v, want %s", got, want)
	}
}

func TestAudit_CursorDoesNotWrap(t *testing.T) {
	m := sizedAudit(80, 17, finding("", audit.Info, "a"), finding("", audit.Info, "b"))
	m, _ = m.update(k("up"))
	if got := selectedMessage(t, m); got != "a" {
		t.Errorf("up at the top selects %q", got)
	}
	m, _ = m.update(k("G"))
	m, _ = m.update(k("down"))
	if got := selectedMessage(t, m); got != "b" {
		t.Errorf("down at the end selects %q", got)
	}
	m, _ = m.update(k("g"))
	if got := selectedMessage(t, m); got != "a" {
		t.Errorf("g selects %q", got)
	}
}

func TestAudit_Filter(t *testing.T) {
	m := sizedAudit(80, 17,
		finding("/s/id_a", audit.Critical, "no passphrase"),
		finding("/s/id_rsa", audit.Warning, "short key"),
		finding("/s/id_c", audit.Info, "old key"),
	)
	m, _ = m.update(k("/"))
	if !m.capturing() {
		t.Fatal("/ should open the filter field")
	}
	m, _ = m.update(k("rsa"))
	m, _ = m.update(k("enter"))
	if m.capturing() || m.list.Len() != 1 {
		t.Fatalf("after enter: capturing=%v, rows=%d", m.capturing(), m.list.Len())
	}
	if line := m.inputLine(80); !strings.Contains(line, "filter: rsa") {
		t.Errorf("the filter in effect is not shown: %q", line)
	}
	m, _ = m.update(k("esc"))
	if m.list.Len() != 3 || selectedMessage(t, m) != "short key" {
		t.Errorf("esc should clear the filter and keep the finding: rows=%d, on %q",
			m.list.Len(), selectedMessage(t, m))
	}

	m, _ = m.update(k("/"))
	m, _ = m.update(k("nothing like this"))
	if view := m.view(); !strings.Contains(view, "no findings match the filter") {
		t.Errorf("no match should say so:\n%s", view)
	}
}

func TestAudit_KeepsTheSelectionAcrossRefresh(t *testing.T) {
	a := finding("", audit.Warning, "StrictHostKeyChecking is disabled")
	b := finding("/s/id_b", audit.Warning, "short key")
	m := sizedAudit(80, 17, a, a, b)
	m, _ = m.update(k("down")) // the second of two equal findings

	report := func(rs ...audit.AuditResult) *appData {
		return &appData{report: audit.AuditReport{Results: rs}}
	}
	m = m.refresh(report(finding("", audit.Critical, "new"), a, a, b)).(auditModel)
	if m.list.Cursor() != 2 {
		t.Errorf("cursor = %d, want the second of the equal findings at 2", m.list.Cursor())
	}
	m, _ = m.update(k("down"))
	m = m.refresh(report(b)).(auditModel)
	if got := selectedMessage(t, m); got != "short key" {
		t.Errorf("selected %q after the rescan", got)
	}
}

// enter on a finding about a key opens that key's details on the SSH Keys tab;
// one about nothing does nothing.
func TestAudit_EnterOpensTheKey(t *testing.T) {
	m := fullModel(t)
	m, _ = sendRoot(t, m, "enter") // another key's details, left open
	m, _ = sendRoot(t, m, "2")
	want := m.keys[1].IdentityPath()
	m.report = audit.AuditReport{Results: []audit.AuditResult{
		finding("", audit.Critical, "no file"),
		finding(want, audit.Warning, "short key"),
	}}
	m = m.refreshAll()

	m, _ = sendRoot(t, m, "enter")
	if m.active != ScreenAudit || len(m.layers[ScreenKeys]) != 1 {
		t.Fatal("enter on a finding about no key should do nothing")
	}
	m, _ = sendRoot(t, m, "down")
	m, _ = sendRoot(t, m, "enter")
	if m.active != ScreenKeys {
		t.Fatalf("active = %v, want ScreenKeys", m.active)
	}
	if got := topIs[keyDetailModel](t, m).key.IdentityPath(); got != want {
		t.Errorf("details of %q, want %q", got, want)
	}
	if n := len(m.layers[ScreenKeys]); n != 1 {
		t.Errorf("layers on SSH Keys = %d, the new details should replace the old", n)
	}
}

func TestAudit_RemovesALeftoverAfterAsking(t *testing.T) {
	m := fullModel(t)
	path := filepath.Join(m.sshDir, ".tmp-1")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m = press(t, m, "2", "/", ".tmp", "enter", "d")
	if m.confirm == nil || !strings.Contains(m.confirm.question, ".tmp-1") {
		t.Fatalf("d should ask about the leftover file; question = %+v", m.confirm)
	}
	m = press(t, m, "n")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("n must keep the file: %v", err)
	}
	m = press(t, m, "d", "y")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("y should remove the file: %v", err)
	}
	if m.status.level != statusSuccess || !strings.Contains(m.status.text, "removed") {
		t.Errorf("status = %+v", m.status)
	}
	if view := m.auditView.view(); strings.Contains(view, ".tmp-1") {
		t.Errorf("the finding should be gone after the rescan:\n%s", view)
	}
}

func TestAudit_RemovesOnlyLeftovers(t *testing.T) {
	m := sizedAudit(80, 17, finding("/s/id_a", audit.Critical, "no passphrase"))
	m.sshDir = "/s"
	_, cmd := m.update(k("d"))
	if msg, ok := runCmd(cmd).(statusMsg); !ok || msg.level != statusNotice {
		t.Errorf("d on a key finding: got %#v, want a notice", runCmd(cmd))
	}
	if hints := hintsOf(m.bindings()); strings.Contains(hints, "d remove") {
		t.Errorf("hints offer removal for a key finding: %q", hints)
	}
}

// The file may be the only copy of a key, so it is put back, not removed.
func TestAudit_KeepsAFileSetAsideWithoutItsOriginal(t *testing.T) {
	m := sizedAudit(80, 17, finding("/s/id_a.pre-restore", audit.Warning, audit.MessageSetAside))
	m.sshDir = "/s"
	_, cmd := m.update(k("d"))
	if msg, ok := runCmd(cmd).(statusMsg); !ok || msg.level != statusNotice || !strings.Contains(msg.text, "id_a") {
		t.Errorf("d on a file set aside: got %#v, want a notice naming the original", runCmd(cmd))
	}
	if hints := hintsOf(m.bindings()); strings.Contains(hints, "d remove") {
		t.Errorf("hints offer removal of the only copy: %q", hints)
	}
}

func TestAudit_DetailsPaneWhenWide(t *testing.T) {
	r := finding("/home/u/.ssh/id_a", audit.Critical, "Private key must have passphrase")
	r.Fix = "Use Keyward to generate a new Ed25519 key"

	wide := sizedAudit(138, 33, r).view()
	for _, want := range []string{"│", "── id_a", "Fix", r.Fix} {
		if !strings.Contains(wide, want) {
			t.Errorf("wide view lacks %q:\n%s", want, wide)
		}
	}
	if narrow := sizedAudit(137, 33, r).view(); strings.Contains(narrow, "│") {
		t.Errorf("no pane below the split width:\n%s", narrow)
	}
}

func TestAudit_StripsControlChars(t *testing.T) {
	r := finding("/s/"+hostileText, audit.Warning, hostileText)
	r.Fix = "rm /s/" + hostileText
	for _, width := range []int{80, 160} {
		assertNoControlBytes(t, "audit", sizedAudit(width, 20, r).view())
	}
}

// The expanded row takes the same lines whatever the finding holds, so the
// rows below it and the footer stay put as the cursor moves.
func TestAudit_ExpandedRowKeepsItsHeight(t *testing.T) {
	full := finding("/s/id_a", audit.Info, "full")
	full.Fix = "fix it"
	fixOnly := finding("", audit.Info, "fix only")
	fixOnly.Fix = "start ssh-agent"
	findings := []audit.AuditResult{full, fixOnly, finding("", audit.Info, "bare")}
	for range 20 {
		findings = append(findings, finding("", audit.Info, "more"))
	}
	findings[3].Message = "below"
	m := sizedAudit(80, 17, findings...)

	for i := range 3 {
		lines := strings.Split(m.view(), "\n")
		if len(lines) != 17 || lines[15] != "" || !strings.Contains(lines[16], "of 23") {
			t.Fatalf("cursor %d: the footer is not at the bottom:\n%s", i, m.view())
		}
		// Grade, counts, blank, header and rule, then four rows and two
		// expanded lines: the fourth finding is always on the eleventh line.
		if !strings.Contains(lines[10], "below") {
			t.Errorf("cursor %d moved the rows below:\n%s", i, m.view())
		}
		m, _ = m.update(k("down"))
	}
}

// A filter that matches nothing leaves the finding selected before it, across
// a refresh too.
func TestAudit_FilterWithNoMatchKeepsTheSelection(t *testing.T) {
	findings := []audit.AuditResult{
		finding("/s/a", audit.Info, "alpha"), finding("/s/b", audit.Info, "beta"),
		finding("/s/c", audit.Info, "gamma"), finding("/s/d", audit.Info, "delta"),
	}
	m := sizedAudit(80, 24, findings...)
	for _, key := range []string{"down", "down", "/", "d", "e", "z", "z", "enter"} {
		m, _ = m.update(k(key))
	}
	if m.list.Len() != 0 {
		t.Fatal("the filter should match nothing")
	}
	m = m.refresh(&appData{sshDir: "/s", report: audit.AuditReport{Results: slices.Clone(findings)}}).(auditModel)
	m, _ = m.update(k("esc"))
	if r, ok := m.selected(); !ok || r.Message != "gamma" {
		t.Errorf("selected %q, want gamma", r.Message)
	}
}

// A theme in the terminal's own colours has no RGB to blend, so its score bar
// is drawn in three steps instead of read as black.
func TestScoreBar_TerminalColoursInSteps(t *testing.T) {
	profile, current := lipgloss.ColorProfile(), kit.Current()
	t.Cleanup(func() {
		lipgloss.SetColorProfile(profile)
		applyTheme(current)
	})
	lipgloss.SetColorProfile(0) // termenv.TrueColor, termenv is only an indirect dependency
	applyTheme(kit.HighContrastTheme)

	bar := ScoreBar(100, 9)
	for _, want := range []string{"91m", "33m", "32m"} {
		if !strings.Contains(bar, want) {
			t.Errorf("bar lacks colour %q: %q", want, bar)
		}
	}
	if strings.Contains(bar, "38;2;0;0;0") {
		t.Errorf("a terminal colour was read as black: %q", bar)
	}
}
