package ui

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/knownhosts"
)

// publicKeyText is a fresh ed25519 key as known_hosts writes it.
func publicKeyText(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

// writeKnownHostsFile writes a known_hosts file with n plain ed25519 entries
// (hosts host1.example … hostN.example) into a fresh temp SSH dir and returns
// that dir.
func writeKnownHostsFile(t *testing.T, n int) string {
	t.Helper()
	sshDir := t.TempDir()
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "host%d.example %s\n", i, publicKeyText(t))
	}
	if err := os.WriteFile(filepath.Join(sshDir, "known_hosts"), []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	return sshDir
}

// khRoot is a root model on the Known Hosts tab of sshDir, read the way the
// program reads it.
func khRoot(t *testing.T, sshDir string) Model {
	t.Helper()
	m := Model{active: ScreenKeys, sshDir: sshDir, vaultDir: t.TempDir(), width: 100, height: 30,
		knownHosts: newKnownHostsModel(nil, sshDir, app.KnownHostsPath(sshDir))}
	m = press(t, m.propagateSize(), "tab", "tab", "tab")
	if m.active != ScreenKnownHosts {
		t.Fatalf("active = %v, want ScreenKnownHosts", m.active)
	}
	return m
}

func khModel(t *testing.T, n int) (Model, string) {
	t.Helper()
	sshDir := writeKnownHostsFile(t, n)
	return khRoot(t, sshDir), filepath.Join(sshDir, "known_hosts")
}

func selectedHost(t *testing.T, m Model) string {
	t.Helper()
	e, ok := m.knownHosts.selected()
	if !ok {
		t.Fatal("nothing is selected")
	}
	return khHostLabel(e)
}

func TestKnownHosts_NavigatePopulatesFromFile(t *testing.T) {
	m, _ := khModel(t, 3)
	if len(m.knownHosts.entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(m.knownHosts.entries))
	}
}

// d asks before anything is forgotten; n or esc withdraws the question and y
// forgets the entry under the cursor.
func TestKnownHosts_ForgetAsksFirst(t *testing.T) {
	m, path := khModel(t, 3)
	before, _ := os.ReadFile(path)
	m = press(t, m, "d")
	if m.confirm == nil || m.confirm.question != "forget host1.example?" {
		t.Fatalf("question = %+v", m.confirm)
	}
	if hints := strings.Join(m.hintsBar(), " "); !strings.Contains(hints, "y forget") || !strings.Contains(hints, "n / esc cancel") {
		t.Errorf("the hints show the answer keys: %q", hints)
	}
	m = press(t, m, "esc")
	if after, _ := os.ReadFile(path); m.confirm != nil || string(after) != string(before) {
		t.Fatal("esc must withdraw the question and leave the file alone")
	}
	if m.active != ScreenKnownHosts {
		t.Fatal("esc on the tab itself goes nowhere")
	}
}

func TestKnownHosts_ForgetRemovesEntryAndKeepsSize(t *testing.T) {
	m, _ := khModel(t, 3)
	m = press(t, m, "down") // host2.example
	wantH := m.knownHosts.height
	m = press(t, m, "d", "y")

	if len(m.knownHosts.entries) != 2 {
		t.Fatalf("entries after forget = %d, want 2", len(m.knownHosts.entries))
	}
	for _, e := range m.knownHosts.entries {
		if e.Hosts[0] == "host2.example" {
			t.Fatal("host2.example should have been forgotten")
		}
	}
	// The "forgot" message takes its rows (plus the blank one above it) from the list.
	if want := wantH - m.messageHeight(); m.knownHosts.height != want || m.knownHosts.width == 0 {
		t.Fatalf("size not retained after forget: w=%d h=%d (want h=%d)",
			m.knownHosts.width, m.knownHosts.height, want)
	}
}

// If known_hosts was rewritten after the screen loaded it, forgetting must not
// remove whatever now sits on the remembered line: it reports the change and
// reloads the list instead.
func TestKnownHosts_ForgetAfterExternalChangeReloads(t *testing.T) {
	m, path := khModel(t, 3)
	m = press(t, m, "down", "down") // host3.example on line 3

	// Another tool drops the first line; host3 moves up to line 2.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := strings.SplitN(string(data), "\n", 2)[1]
	if err := os.WriteFile(path, []byte(rewritten), 0o600); err != nil {
		t.Fatal(err)
	}
	m = press(t, m, "d", "y")

	if m.status.level != statusError || !strings.Contains(m.status.text, "not forgotten") {
		t.Fatalf("expected an error telling the user the file changed; got %+v", m.status)
	}
	if got, _ := os.ReadFile(path); string(got) != rewritten {
		t.Fatalf("known_hosts modified despite the change:\n%s", got)
	}
	if len(m.knownHosts.entries) != 2 {
		t.Fatalf("entries after reload = %d, want 2", len(m.knownHosts.entries))
	}
}

func TestKnownHosts_EmptyScreenNoCrash(t *testing.T) {
	m := knownHostsModel{width: 80, height: 20}
	// d on an empty list is a no-op and must not panic.
	m, cmd := m.update(k("d"))
	if cmd != nil {
		t.Fatal("d on empty list should do nothing")
	}
	if !strings.Contains(m.view(), "no known_hosts entries") {
		t.Fatalf("empty view missing placeholder:\n%s", m.view())
	}
}

func TestKnownHosts_CursorStaysOnItsEntry(t *testing.T) {
	m, path := khModel(t, 3)
	m = press(t, m, "up")
	if got := selectedHost(t, m); got != "host1.example" {
		t.Errorf("up at the top selects %q", got)
	}
	m = press(t, m, "G", "down")
	if got := selectedHost(t, m); got != "host3.example" {
		t.Errorf("down at the end selects %q", got)
	}

	// Another tool drops the first line while the user is elsewhere.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.SplitN(string(data), "\n", 2)[1]), 0o600); err != nil {
		t.Fatal(err)
	}
	m = press(t, m, "1", "4")
	if got := selectedHost(t, m); got != "host3.example" {
		t.Errorf("after the reload the cursor is on %q, want host3.example", got)
	}
}

func TestKnownHosts_FilterByHost(t *testing.T) {
	m, _ := khModel(t, 12)
	m = press(t, m, "/", "host1", "enter")
	if m.knownHosts.list.Len() != 4 { // 1, 10, 11, 12
		t.Fatalf("rows = %d, want 4", m.knownHosts.list.Len())
	}
	if got := m.knownHosts.summary(); got != "4 of 12 entries" {
		t.Errorf("summary = %q", got)
	}
	m = press(t, m, "esc")
	if m.knownHosts.list.Len() != 12 || m.active != ScreenKnownHosts {
		t.Errorf("esc should clear the filter and stay: rows = %d", m.knownHosts.list.Len())
	}
}

// khDetailsRoot holds one revoked entry with two names and a comment.
func khDetailsRoot(t *testing.T) (Model, knownhosts.Entry) {
	t.Helper()
	sshDir := t.TempDir()
	line := "@revoked a.example,10.0.0.1 " + publicKeyText(t) + " old key\n"
	if err := os.WriteFile(filepath.Join(sshDir, "known_hosts"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	m := khRoot(t, sshDir)
	return m, m.knownHosts.entries[0]
}

func TestKnownHosts_EnterShowsTheWholeEntry(t *testing.T) {
	m, e := khDetailsRoot(t)
	m = press(t, m, "enter")
	view := topIs[khEntryModel](t, m).view()
	for _, want := range []string{"a.example", "10.0.0.1", "ssh-ed25519", e.Fingerprint, "@revoked", "old key", "Line"} {
		if !strings.Contains(view, want) {
			t.Errorf("details lack %q:\n%s", want, view)
		}
	}
	m = press(t, m, "esc")
	topIs[knownHostsModel](t, m)
}

func TestKnownHosts_CopiesTheFingerprint(t *testing.T) {
	m, e := khDetailsRoot(t)
	want := copyMsg{text: e.Fingerprint, what: "fingerprint"}
	for name, sc := range map[string]screen{
		"list":    m.knownHosts,
		"details": khEntryModel{entry: e},
	} {
		_, cmd := sc.handle(k("c"))
		if got, ok := runCmd(cmd).(copyMsg); !ok || got != want {
			t.Errorf("%s: c sent %#v", name, runCmd(cmd))
		}
	}
}

func TestKnownHosts_ForgetFromDetailsClosesThem(t *testing.T) {
	m, path := khModel(t, 2)
	m = press(t, m, "enter", "d", "y")
	topIs[knownHostsModel](t, m)
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "host1.example") {
		t.Errorf("host1.example is still there:\n%s", data)
	}
}

// The fingerprint is cut where it does not fit and whole, with the line
// number beside it, where it does.
func TestKnownHosts_ColumnsFollowTheWidth(t *testing.T) {
	m, _ := khModel(t, 2)
	fp := m.knownHosts.entries[0].Fingerprint
	narrow := strings.Join(m.knownHosts.tableLines(78), "\n")
	if strings.Contains(narrow, fp) || strings.Contains(narrow, "Line") || !strings.Contains(narrow, "SHA256:") {
		t.Errorf("78 columns:\n%s", narrow)
	}
	wide := strings.Join(m.knownHosts.tableLines(200), "\n")
	if !strings.Contains(wide, fp) || !strings.Contains(wide, "Line") {
		t.Errorf("200 columns:\n%s", wide)
	}
}

func TestKnownHosts_StripsControlChars(t *testing.T) {
	e := knownhosts.Entry{Hosts: []string{hostileText}, KeyType: "ssh-ed25519",
		Fingerprint: "SHA256:x", Comment: hostileText, LineNum: 1}
	for _, width := range []int{80, 160} {
		m := newKnownHostsModel([]knownhosts.Entry{e}, "/s", "/s/known_hosts").setSize(width, 20)
		assertNoControlBytes(t, "known hosts", m.view())
	}
	assertNoControlBytes(t, "entry details", khEntryModel{entry: e}.setSize(80, 20).view())
}

// An entry with more names than the screen holds scrolls above the footer.
func TestKnownHosts_LongDetailsScroll(t *testing.T) {
	e := knownhosts.Entry{KeyType: "ssh-ed25519", Fingerprint: "SHA256:x", LineNum: 1}
	for i := range 30 {
		e.Hosts = append(e.Hosts, fmt.Sprintf("alias%02d.example", i))
	}
	sc := khEntryModel{entry: e}.setSize(78, 17)
	for _, first := range []string{"1–15 of", "2–16 of"} {
		lines := strings.Split(sc.view(), "\n")
		if len(lines) != 17 || lines[15] != "" || !strings.Contains(lines[16], first) {
			t.Fatalf("footer should read %q:\n%s", first, sc.view())
		}
		sc, _ = sc.handle(k("down"))
	}
}

// A filter that matches nothing leaves the entry selected before it, also when
// its first letters matched another one.
func TestKnownHosts_FilterWithNoMatchKeepsTheSelection(t *testing.T) {
	for _, keys := range [][]string{{"esc"}, {"enter", "esc"}, {"enter", "/", "esc"}} {
		m, _ := khModel(t, 5)
		list := m.knownHosts
		for _, key := range []string{"down", "down", "/", "h", "o", "s", "t", "5", "z", "z"} {
			list, _ = list.update(k(key))
		}
		if list.list.Len() != 0 {
			t.Fatal("the filter should match nothing")
		}
		for _, key := range keys {
			list, _ = list.update(k(key))
		}
		if e, ok := list.selected(); !ok || khHostLabel(e) != "host3.example" {
			t.Errorf("%v: selected %q, want host3.example", keys, khHostLabel(e))
		}
	}
}

// The side pane's kept lines are those of the entry and width asked for.
func TestKnownHosts_PaneFollowsTheEntryAndWidth(t *testing.T) {
	a := knownhosts.Entry{Hosts: []string{"a.example"}, Comment: strings.Repeat("word ", 40), LineNum: 1, Raw: "a"}
	b := knownhosts.Entry{Hosts: []string{"b.example"}, LineNum: 2, Raw: "b"}
	p := &khPane{}
	for _, tc := range []struct {
		e     knownhosts.Entry
		width int
	}{{a, 60}, {a, 90}, {b, 90}, {a, 90}} {
		got, want := p.of(tc.e, tc.width), wrapKhDetails(tc.e, tc.width)
		if got.title != want.title || got.width != want.width || got.size() != want.size() {
			t.Errorf("%s at %d: got %s at %d, %d lines", want.title, tc.width, got.title, got.width, got.size())
		}
	}
}

// The details of a huge entry are wrapped once per width, not on every key.
func TestKnownHosts_HugeEntryStaysResponsive(t *testing.T) {
	e := knownhosts.Entry{Hosts: []string{"h.example"}, KeyType: "ssh-ed25519",
		Fingerprint: "SHA256:x", Comment: strings.Repeat("x", 2<<20), LineNum: 1, Raw: "h"}
	sc := khEntryModel{entry: e}.setSize(78, 17)
	list := newKnownHostsModel([]knownhosts.Entry{e}, "/s", "/s/known_hosts").setSize(160, 20)
	list.view()

	start := time.Now()
	for range 100 {
		sc, _ = sc.handle(k("down"))
		sc.view()
		sc.bindings()
		list.view()
	}
	// Far above what 100 keys take, far below wrapping 2 MB for each of them.
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("100 keys took %v", d)
	}
	if view := sc.view(); !strings.Contains(view, "101–115 of") {
		t.Errorf("the details did not scroll:\n%s", view)
	}
}
