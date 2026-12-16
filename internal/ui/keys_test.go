package ui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

// TestKeyList_PublicOnlySeverity ensures the key-list badge reflects a public-only
// key's audit findings (recorded under its public path), instead of showing "OK".
func TestKeyList_PublicOnlySeverity(t *testing.T) {
	pub := "/ssh/legacy.pub"
	k := keys.Key{PublicKeyPath: pub, IsPublicOnly: true, Algorithm: "ssh-dss"}
	results := []audit.AuditResult{{KeyPath: pub, Severity: audit.Critical, Category: audit.CategoryKey, Message: "weak"}}

	m := newKeyListModel([]keys.Key{k}, results, "/ssh")
	if len(m.items) != 1 {
		t.Fatalf("want 1 item, got %d", len(m.items))
	}
	if m.items[0].severity != audit.Critical {
		t.Errorf("public-only key severity = %q, want CRITICAL", m.items[0].severity)
	}
}

// TestUnparseableKey_AuditFindingsReachTheUI guards the coupling between the
// audit and the UI: both resolve a key through IdentityPath, and the list looks
// findings up by that path in a plain map. If the two ever diverge again the
// lookup silently yields no severity, so the badge assertion is the tripwire.
func TestUnparseableKey_AuditFindingsReachTheUI(t *testing.T) {
	dir := t.TempDir()
	writeKeyPair(t, dir, "id_junk", []byte("JUNK\n-----BEGIN OPENSSH PRIVATE KEY-----\n"))

	ks, err := keys.Parse(dir)
	if err != nil {
		t.Fatal(err)
	}
	report := audit.Run(ks, nil, dir)

	var found bool
	for _, r := range report.Results {
		if strings.Contains(r.Message, "not recognized") {
			found = true
			if r.KeyPath != ks[0].UnparsedPrivatePath {
				t.Errorf("finding KeyPath = %q, want the private file %q", r.KeyPath, ks[0].UnparsedPrivatePath)
			}
		}
	}
	if !found {
		t.Fatal("no \"not recognized\" finding")
	}

	list := newKeyListModel(ks, report.Results, dir)
	if list.items[0].severity != audit.Warning {
		t.Errorf("list severity = %q, want WARNING (findings did not reach the UI)", list.items[0].severity)
	}

	detail := newKeyDetailModel(ks[0], report.Results, nil, false)
	if len(detail.findings) == 0 {
		t.Error("detail screen shows no findings")
	}
	detail.width, detail.height = 120, 30
	out := detail.view()
	if !strings.Contains(out, "id_junk") || !strings.Contains(out, "not recognized") {
		t.Error("detail view must name the private file and mark it as not recognized")
	}
}

func keyFixture() []keys.Key {
	return []keys.Key{
		{PrivateKeyPath: "/home/u/.ssh/id_ed25519", Algorithm: "ssh-ed25519", BitSize: 256},
		{PrivateKeyPath: "/home/u/.ssh/id_rsa", Algorithm: "ssh-rsa", BitSize: 2048},
	}
}

const keyDir = "/home/u/.ssh"

// keyNamed is a usable key pair in keyDir whose fingerprint is its name.
func keyNamed(name string) keys.Key {
	priv := filepath.Join(keyDir, name)
	return keys.Key{
		PrivateKeyPath: priv, PublicKeyPath: priv + ".pub",
		Algorithm: "ssh-ed25519", BitSize: 256, Fingerprint: name,
	}
}

// keyData is what a test's key tab is refreshed with: a clipboard and an
// ssh-agent holding nothing.
func keyData(ks ...keys.Key) *appData {
	return &appData{
		sshDir: keyDir, keys: ks, clip: app.ClipboardSystem,
		agent: app.Agent{Available: true, Loaded: map[string]bool{}},
	}
}

// keyTab is the SSH Keys tab showing d in a body of the given size.
func keyTab(d *appData, width, height int) keyListModel {
	m := newKeyListModel(nil, nil, d.sshDir).refresh(d)
	return m.setSize(width, height).(keyListModel)
}

func keysShown(m keyListModel) string {
	var out []string
	for _, i := range m.shown {
		out = append(out, m.name(m.items[i].key))
	}
	return strings.Join(out, " ")
}

func keysSelected(m keyListModel) string {
	k, _ := m.selected()
	return filepath.Base(k.IdentityPath())
}

func TestKeys_SearchFilters(t *testing.T) {
	m := keyTab(keyData(keyNamed("id_ed25519"), keyNamed("id_rsa")), 100, 20)
	m, _ = keysPress(t, m, "/", "rsa")
	if got := keysShown(m); got != "id_rsa" {
		t.Fatalf("filter 'rsa' shows %q", got)
	}
}

// Backspace deletes whole runes, never panicking on multibyte input.
func TestKeys_SearchBackspaceByRune(t *testing.T) {
	m := keyTab(keyData(keyNamed("id_rsa")), 100, 20)
	m, _ = keysPress(t, m, "/", "rs😀")
	for _, want := range []string{"rs", "r"} {
		m, _ = keysPress(t, m, "backspace")
		if got := m.filter.Query(); got != want {
			t.Fatalf("after backspace query = %q, want %q", got, want)
		}
	}
}

func TestKeys_SearchEscClearsEnterKeeps(t *testing.T) {
	m := keyTab(keyData(keyNamed("id_ed25519"), keyNamed("id_rsa")), 100, 20)
	m, _ = keysPress(t, m, "/", "rsa", "enter")
	if m.filter.Typing() || m.filter.Query() != "rsa" || !strings.Contains(hintsOf(m.bindings()), "esc clear filter") {
		t.Fatalf("enter should keep the filter: query = %q", m.filter.Query())
	}
	m, _ = keysPress(t, m, "esc")
	if m.filter.Query() != "" || len(m.shown) != 2 {
		t.Fatalf("esc should clear the filter: query = %q, %d shown", m.filter.Query(), len(m.shown))
	}
	if got := keysSelected(m); got != "id_rsa" {
		t.Errorf("clearing the filter moved the cursor to %s", got)
	}
}

// A query that matches nothing leaves no selection to come back from, so the
// one from before filtering returns: after esc, typed or kept, and after the
// query is erased.
func TestKeys_SelectionSurvivesAFilterWithoutMatches(t *testing.T) {
	start := keyTab(keyData(keyNamed("aa"), keyNamed("bb"), keyNamed("cc")), 100, 20)
	start, _ = keysPress(t, start, "down", "down")
	for name, keys := range map[string][]string{
		"esc while typing":      {"/", "zz", "esc"},
		"esc after enter":       {"/", "zz", "enter", "esc"},
		"reopened, then esc":    {"/", "zz", "enter", "/", "esc"},
		"after a partial match": {"/", "a", "z", "esc"},
		"query erased":          {"/", "z", "backspace"},
	} {
		m, _ := keysPress(t, start, keys...)
		if got := keysSelected(m); got != "cc" {
			t.Errorf("%s: selected %s, want cc", name, got)
		}
	}
}

func TestKeys_CursorDoesNotWrap(t *testing.T) {
	m := keyTab(keyData(keyNamed("a"), keyNamed("b")), 100, 20)
	m, _ = keysPress(t, m, "up")
	if got := keysSelected(m); got != "a" {
		t.Fatalf("up on the first row selects %s", got)
	}
	m, _ = keysPress(t, m, "down", "down")
	if got := keysSelected(m); got != "b" {
		t.Fatalf("down on the last row selects %s", got)
	}
}

// A rescan keeps the cursor on the same key and the filter in effect.
func TestKeys_RefreshKeepsCursorAndFilter(t *testing.T) {
	m := keyTab(keyData(keyNamed("id_b"), keyNamed("id_c"), keyNamed("other")), 100, 20)
	m, _ = keysPress(t, m, "/", "id_", "enter", "down")

	next := m.refresh(keyData(keyNamed("id_a"), keyNamed("id_b"), keyNamed("id_c"), keyNamed("other"))).(keyListModel)
	if got := keysSelected(next); got != "id_c" {
		t.Errorf("cursor moved to %s", got)
	}
	if got := keysShown(next); got != "id_a id_b id_c" {
		t.Errorf("filter lost: %q", got)
	}
	// The selected key is gone: the cursor stays where it was.
	next = next.refresh(keyData(keyNamed("id_a"), keyNamed("id_b"))).(keyListModel)
	if got := keysSelected(next); got != "id_b" {
		t.Errorf("after the selected key went, cursor on %s", got)
	}
}

func TestKeys_EmptyList(t *testing.T) {
	m := keyTab(keyData(), 160, 20)
	if v := m.view(); !strings.Contains(v, "no keys · press a to create one") {
		t.Fatalf("empty list:\n%s", v)
	}
	hints := hintsOf(m.bindings())
	for _, absent := range []string{"enter open", "d delete", "c copy"} {
		if strings.Contains(hints, absent) {
			t.Errorf("nothing to act on, yet the hints offer %q: %s", absent, hints)
		}
	}
	if _, cmd := keysPress(t, m, "d"); cmd != nil {
		t.Error("d on an empty list did something")
	}
}

func TestKeys_AgentColumnAndSummary(t *testing.T) {
	d := keyData(keyNamed("id_a"), keyNamed("id_b"))
	d.agent.Loaded["id_a"] = true

	m := keyTab(d, 98, 20) // a terminal 100 wide
	if v := m.view(); !strings.Contains(v, "Agent") || !strings.Contains(v, "●") {
		t.Errorf("no agent column:\n%s", v)
	}
	if got := m.summary(); got != "2 keys · 1 in agent" {
		t.Errorf("summary = %q", got)
	}
	narrow := keyTab(d, 78, 17) // a terminal 80 wide
	if strings.Contains(narrow.view(), "Agent") {
		t.Error("at 80 columns the agent column gives way to the names")
	}
	if got := narrow.summary(); got != "2 keys" {
		t.Errorf("the header has no room for the agent count there, got %q", got)
	}
	if strings.Contains(hintsOf(m.bindings()), "add to agent") {
		t.Error("a loaded key cannot be added again")
	}
	m, _ = keysPress(t, m, "down")
	if !strings.Contains(hintsOf(m.bindings()), "A add to agent") {
		t.Errorf("hints = %s", hintsOf(m.bindings()))
	}
}

func TestKeys_WithoutAnAgent(t *testing.T) {
	d := keyData(keyNamed("id_a"))
	d.agent = app.Agent{Note: "SSH_AUTH_SOCK is not set"}
	m := keyTab(d, 98, 20)

	if v := m.view(); strings.Contains(v, "Agent") {
		t.Errorf("no agent, no column:\n%s", v)
	}
	if got := m.summary(); got != "1 key" {
		t.Errorf("summary = %q", got)
	}
	for _, hints := range []string{hintsOf(m.bindings()), hintsOf(m.helpBindings())} {
		if strings.Contains(hints, "agent") {
			t.Errorf("A is not available: %s", hints)
		}
	}
	_, cmd := keysPress(t, m, "A")
	if got, ok := runCmd(cmd).(statusMsg); !ok || got.text != "ssh-agent not available: SSH_AUTH_SOCK is not set" {
		t.Errorf("A should say why, got %#v", runCmd(cmd))
	}
}

func TestKeys_AgentOnProtectedKeyAsksForThePassphrase(t *testing.T) {
	key := keyNamed("id_a")
	key.HasPassphrase = true
	_, cmd := keysPress(t, keyTab(keyData(key), 100, 20), "A")
	if _, ok := runCmd(cmd).(pushMsg); !ok {
		t.Fatalf("a protected key needs its passphrase first, got %T", runCmd(cmd))
	}
}

func TestKeys_CopyNeedsAClipboardAndAPublicKey(t *testing.T) {
	bare := keyNamed("id_a")
	bare.PublicKeyPath = ""
	noClip := keyData(keyNamed("id_a"))
	noClip.clip = app.ClipboardNone

	if !strings.Contains(hintsOf(keyTab(keyData(keyNamed("id_a")), 100, 20).bindings()), "c copy pubkey") {
		t.Error("c is missing")
	}
	for name, d := range map[string]*appData{"no clipboard": noClip, "no public file": keyData(bare)} {
		m := keyTab(d, 100, 20)
		if strings.Contains(hintsOf(m.bindings()), "copy") {
			t.Errorf("%s: c is offered", name)
		}
		_, cmd := keysPress(t, m, "c")
		if got, ok := runCmd(cmd).(statusMsg); !ok || got.level != statusNotice {
			t.Errorf("%s: c should say why, got %#v", name, runCmd(cmd))
		}
	}
}

// d asks first, naming the files; only y removes them.
func TestKeys_DeleteAsksThenRemovesTheFiles(t *testing.T) {
	m := fullModel(t)
	if _, err := keys.GenerateKeys(m.sshDir, keys.GenerateOptions{
		Algorithm: keys.AlgorithmEd25519, Filename: "id_gone", AllowEmptyPassphrase: true,
	}); err != nil {
		t.Fatal(err)
	}
	ks, err := keys.Parse(m.sshDir)
	if err != nil {
		t.Fatal(err)
	}
	m.keys = ks
	m = m.refreshAll()
	priv := filepath.Join(m.sshDir, "id_gone")

	m, _ = sendRoot(t, m, "d")
	if m.confirm == nil || !strings.Contains(m.confirm.question, "delete id_gone and id_gone.pub from") {
		t.Fatalf("question = %+v", m.confirm)
	}
	m, _ = sendRoot(t, m, "n")
	if _, err := os.Stat(priv); err != nil {
		t.Fatalf("n removed the key: %v", err)
	}
	m, _ = sendRoot(t, m, "d")
	m = press(t, m, "y")
	for _, p := range []string{priv, priv + ".pub"} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there (%v)", filepath.Base(p), err)
		}
	}
	if len(m.keyList.items) != 0 {
		t.Errorf("the list still shows %d keys", len(m.keyList.items))
	}
}

// The pane beside the list appears on a terminal kit.SplitMin wide.
func TestKeys_DetailsPaneOnWideTerminal(t *testing.T) {
	key := keyNamed("id_work")
	key.Comment = "me@laptop"
	cfg := config.ParseBytes("config", []byte("Host github.com\n    IdentityFile "+key.PrivateKeyPath+"\n"))
	d := keyData(key)
	d.cfg = &cfg
	d.store = &storage.Store{Keys: map[string]storage.KeyMetadata{
		key.Fingerprint: {Fingerprint: key.Fingerprint, Tags: []string{"work", "git"}, Note: "main laptop key"},
	}}
	d.report.Results = []audit.AuditResult{{KeyPath: key.IdentityPath(), Severity: audit.Warning, Message: "key is old"}}

	wide := keyTab(d, 138, 34).view() // a terminal 140 wide
	for _, want := range []string{"Fingerprint", "me@laptop", "github.com", "work, git", "main laptop key", "key is old", "not loaded"} {
		if !strings.Contains(wide, want) {
			t.Errorf("pane lacks %q:\n%s", want, wide)
		}
	}
	if narrow := keyTab(d, 137, 34).view(); strings.Contains(narrow, "Fingerprint") {
		t.Errorf("no pane below %d columns:\n%s", 140, narrow)
	}
	// A pane taller than the body is cut and says where the rest is.
	if short := keyTab(d, 138, 8).view(); !strings.Contains(short, "enter shows the rest") || strings.Count(short, "\n") != 7 {
		t.Errorf("short pane:\n%s", short)
	}
}

// A default key with no host block says ssh still offers it; with a config that
// cannot be read the hosts are unknown, and the pane claims neither.
func TestKeys_PaneHostsOfADefaultKey(t *testing.T) {
	d := keyData(keyNamed("id_ed25519"))
	if view := keyTab(d, 138, 34).view(); !strings.Contains(view, "default key:") {
		t.Errorf("pane lacks the default key note:\n%s", view)
	}
	d.cfgErr = errors.New("permission denied")
	view := keyTab(d, 138, 34).view()
	_, row, ok := strings.Cut(view, "Hosts")
	row, _, _ = strings.Cut(row, "\n")
	if !ok || strings.TrimSpace(row) != "-" {
		t.Errorf("Hosts row = %q, want -:\n%s", row, view)
	}
}

func TestKeys_PaneNeverSplitsAFingerprint(t *testing.T) {
	key := keyNamed("id_work")
	key.Fingerprint = "SHA256:" + strings.Repeat("a1B2", 10) + "xyz"
	d := keyData(key)

	lineWith := func(view, sub string) string {
		for l := range strings.SplitSeq(view, "\n") {
			if strings.Contains(l, sub) {
				return l
			}
		}
		return ""
	}
	// At 140 columns it does not fit beside its label.
	view := keyTab(d, 138, 34).view()
	if l := lineWith(view, "Fingerprint"); l == "" || strings.Contains(l, "SHA256") {
		t.Errorf("label line = %q, want the label alone:\n%s", l, view)
	}
	if lineWith(view, key.Fingerprint) == "" {
		t.Errorf("the fingerprint is not whole on one line:\n%s", view)
	}
	// On a wider terminal it does.
	view = keyTab(d, 198, 34).view()
	if l := lineWith(view, "Fingerprint"); !strings.Contains(l, key.Fingerprint) {
		t.Errorf("label line = %q, want the fingerprint beside it", l)
	}
	// With no room even for a line of its own it is cut, not wrapped.
	pane := strings.Join(keyTab(d, 138, 34).paneLines(key, 40), "\n")
	if !strings.Contains(pane, "SHA256:a1B2") || !strings.Contains(pane, "…") || strings.Contains(pane, "xyz") {
		t.Errorf("narrow pane:\n%s", pane)
	}
}

func TestKeys_ImportOpensAForm(t *testing.T) {
	m := fullModel(t)
	m, _ = sendRoot(t, m, "i")
	topIs[importModel](t, m)
	// The form takes every key: q is typed, not a quit.
	m, _ = sendRoot(t, m, "q")
	if got := topIs[importModel](t, m).form.Value(importPath); got != "q" {
		t.Errorf("path = %q", got)
	}
	m, _ = sendRoot(t, m, "esc")
	topIs[keyListModel](t, m)
}

// Regression: rebuilding the key list after an import must not collapse its
// viewport to a single row (it lost width/height before propagateSize was added).
func TestKeys_ImportKeepsListSize(t *testing.T) {
	m := Model{active: ScreenKeys, width: 100, height: 40, keys: keyFixture()}
	m.keyList = newKeyListModel(m.keys, nil, "")
	m = m.propagateSize()
	baseline := m.keyList.height
	if baseline <= 1 {
		t.Fatalf("baseline list height = %d, want > 1", baseline)
	}

	next, _ := m.Update(keyImportedMsg{key: keys.Key{
		PrivateKeyPath: "/home/u/.ssh/imported", Algorithm: "ssh-ed25519", BitSize: 256,
	}})
	m = next.(Model)

	// The success message takes its rows (plus the blank one above it) from the list.
	if want := baseline - m.messageHeight(); m.keyList.height != want || want <= 1 {
		t.Fatalf("list height after import = %d, want %d", m.keyList.height, want)
	}
	if len(m.keyList.items) != 3 {
		t.Fatalf("imported key not added: %d items", len(m.keyList.items))
	}
}

// Regression: a key with no usable private key has no PrivateKeyPath, and the
// list row, the detail heading and the search index all keyed off that field. The
// row rendered nameless, the detail screen said "Key:" and nothing else, and
// Modified printed the zero time. Reported on Windows 26.07.
func TestKeys_KeysWithoutUsablePrivateKeyAreNamed(t *testing.T) {
	tests := []struct {
		name     string
		key      keys.Key
		wantName string
	}{
		{
			// Identity is the private file: that is the one the user has to fix.
			name: "unparseable private half",
			key: keys.Key{
				UnparsedPrivatePath: "/home/u/.ssh/id_junk",
				PublicKeyPath:       "/home/u/.ssh/id_junk.pub",
				Algorithm:           "ssh-ed25519",
				BitSize:             256,
				Comment:             "junk@keyward",
			},
			wantName: "id_junk",
		},
		{
			name: "public only",
			key: keys.Key{
				PublicKeyPath: "/home/u/.ssh/id_orphan.pub",
				IsPublicOnly:  true,
				Algorithm:     "ssh-ed25519",
				BitSize:       256,
			},
			wantName: "id_orphan.pub",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list := keyTab(keyData(tt.key), 100, 20)
			if out := list.view(); !strings.Contains(out, tt.wantName) {
				t.Errorf("list row must be named %q", tt.wantName)
			}

			// Searching by name must find it too, not just by comment or algorithm.
			list, _ = keysPress(t, list, "/", tt.wantName)
			if got := len(list.shown); got != 1 {
				t.Errorf("search by name matched %d rows, want 1", got)
			}

			detail := newKeyDetailModel(tt.key, nil, nil, false)
			detail.width, detail.height = 120, 30
			out := detail.view()
			// Assert on the heading line alone: the path fields further down also
			// contain the filename, so a whole-output match would pass even when the
			// heading is empty.
			heading := strings.SplitN(out, "\n", 2)[0]
			if !strings.Contains(heading, " "+filepath.Base(tt.wantName)+" ") {
				t.Errorf("detail heading must name the key; got %q", heading)
			}
			if strings.Contains(out, "0001-01-01") {
				t.Error("zero modification time must not be printed as a date")
			}
		})
	}
}

// A key comment and a file name are free text off disk. Rendered raw, an ESC
// sequence in them would drive the terminal (OSC 52 rewrites the clipboard), so
// the key list, its pane and the detail screen must strip control characters.
func TestKeys_StripControlCharsFromDiskStrings(t *testing.T) {
	hostile := "evil\x1b]52;c;cm0gLXJmIH4=\x07\u009b2J"
	key := keys.Key{
		PrivateKeyPath: "/ssh/id_" + hostile, PublicKeyPath: "/ssh/id_" + hostile + ".pub",
		Algorithm: "ssh-ed25519", Fingerprint: "SHA256:x", Comment: hostile,
	}
	results := []audit.AuditResult{{
		KeyPath: key.IdentityPath(), Severity: audit.Critical, Category: audit.CategoryKey,
		Message: "Permissions must be 0600 " + hostile, Fix: "chmod 600 " + key.PrivateKeyPath,
	}}
	d := keyData(key)
	d.sshDir, d.report.Results = "/ssh", results
	d.store = &storage.Store{Keys: map[string]storage.KeyMetadata{
		key.Fingerprint: {Fingerprint: key.Fingerprint, Note: hostile},
	}}

	detail := newKeyDetailModel(key, results, nil, false)
	detail.width, detail.height = 160, 40

	for name, out := range map[string]string{"list": keyTab(d, 160, 40).view(), "detail": detail.view()} {
		for _, b := range []byte{0x1b, 0x07, 0x9b} {
			if strings.IndexByte(out, b) >= 0 {
				t.Errorf("%s view contains control byte %#x:\n%q", name, b, out)
			}
		}
	}
	if !strings.Contains(detail.view(), "evil]52;c;cm0gLXJmIH4=2J") {
		t.Error("the printable part of the comment should still be shown")
	}
}

// A long list must scroll only when the cursor reaches an edge of the window.
func TestKeys_ScrollMovesOnlyAtEdges(t *testing.T) {
	var ks []keys.Key
	for i := range 30 {
		ks = append(ks, keys.Key{PublicKeyPath: fmt.Sprintf("/ssh/k%02d.pub", i), IsPublicOnly: true})
	}
	m := Model{active: ScreenKeys, keys: ks, sshDir: "/ssh", width: 120, height: 25}
	m.keyList = newKeyListModel(ks, nil, "/ssh")
	m = m.propagateSize()
	rows := m.keyList.list.Rows()

	move := func(key string, n int) {
		for range n {
			next, _ := m.Update(k(key))
			m = next.(Model)
		}
	}
	rowName := regexp.MustCompile(`k\d\d\.pub`)
	firstRow := func() string { return rowName.FindString(m.keyList.view()) }
	name := func(i int) string { return fmt.Sprintf("k%02d.pub", i) }

	move("down", rows+5) // cursor below the first screen: the window follows
	if got, want := firstRow(), name(6); got != want {
		t.Fatalf("after scrolling down the first row = %s, want %s", got, want)
	}
	move("up", rows-1) // back up to the top edge: the cursor moves, the list stays
	if got, want := firstRow(), name(6); got != want {
		t.Errorf("moving up inside the window scrolled it: first row %s, want %s", got, want)
	}
	move("up", 1) // one more crosses the top edge: now it scrolls by one
	if got, want := firstRow(), name(5); got != want {
		t.Errorf("crossing the top edge: first row %s, want %s", got, want)
	}
	// The footer fills the body: an empty line, then which rows show.
	lines := strings.Split(stripANSI(m.keyList.view()), "\n")
	n := len(lines)
	if n != m.keyList.height || lines[n-2] != "" || strings.TrimSpace(lines[n-1]) != fmt.Sprintf("6–%d of 30", rows+5) {
		t.Errorf("footer (%d lines, height %d):\n%s", n, m.keyList.height, strings.Join(lines, "\n"))
	}
}

// Without a footer the rows take every line under the table header.
func TestKeys_NoFooterWhenEverythingShows(t *testing.T) {
	m := keyTab(keyData(keyNamed("a"), keyNamed("b")), 100, 4)
	if got := m.list.Rows(); got != 2 {
		t.Errorf("rows = %d, want 2", got)
	}
	if v := stripANSI(m.view()); strings.Contains(v, " of ") {
		t.Errorf("a footer with nothing to scroll:\n%s", v)
	}
}

func TestKeys_AlgorithmNames(t *testing.T) {
	for in, want := range map[string]string{
		"ssh-ed25519":                        "ed25519",
		"ssh-rsa":                            "rsa",
		"ssh-dss":                            "dss",
		"ecdsa-sha2-nistp521":                "ecdsa",
		"sk-ssh-ed25519@openssh.com":         "sk-ed25519",
		"sk-ecdsa-sha2-nistp256@openssh.com": "sk-ecdsa",
		"ssh-ed25519-cert-v01@openssh.com":   "ed25519-cert",
		"":                                   "",
	} {
		if got := keyAlgoName(in); got != want {
			t.Errorf("keyAlgoName(%q) = %q, want %q", in, got, want)
		}
	}
}

// keysStepData gives the crowded model what the key tab can show: an agent with
// half the keys loaded and long metadata.
func keysStepData(_ *testing.T, m Model) Model {
	m.agent = app.Agent{Available: true, Loaded: map[string]bool{}}
	meta := map[string]storage.KeyMetadata{}
	for i, key := range m.keys {
		m.agent.Loaded[key.Fingerprint] = i%2 == 0
		meta[key.Fingerprint] = storage.KeyMetadata{
			Fingerprint: key.Fingerprint,
			Tags:        []string{"work", "personal", "server", "deploy", "git", "backup"},
			Note:        strings.Repeat("a long note line ", 12) + "\nsecond\nthird\nfourth\nfifth",
		}
	}
	m.store = &storage.Store{Keys: meta}
	return m.refreshAll()
}

func keysStepMsg(msg tea.Msg) frameStep {
	return func(_ *testing.T, m Model) Model {
		next, _ := m.Update(msg)
		return next.(Model)
	}
}

// keysStepExpect fails a mode that did not reach the state it is named after.
func keysStepExpect(want string) frameStep {
	return func(t *testing.T, m Model) Model {
		t.Helper()
		if v := stripANSI(m.View()); !strings.Contains(v, want) {
			t.Errorf("view lacks %q:\n%s", want, v)
		}
		return m
	}
}

func TestFrame_KeyTabModes(t *testing.T) {
	long := "/Users/someone/Downloads/projects/archive/old-laptop/.ssh/id_ed25519_backup_2019"
	with := func(steps ...frameStep) frameStep { return stepThen(append([]frameStep{keysStepData}, steps...)...) }
	noKeys := func(_ *testing.T, m Model) Model {
		m.keys, m.report = nil, audit.AuditReport{}
		return m.refreshAll()
	}
	refresh := func(_ *testing.T, m Model) Model { return m.refreshAll() }
	longAgentError := func(_ *testing.T, m Model) Model {
		m.agent = app.Agent{Note: "dial unix /private/tmp/com.apple.launchd.Ab12Cd34Ef/Listeners: connect: connection refused"}
		return m.refreshAll()
	}
	taken := importResultMsg{errMsg{&app.FieldError{
		Field: app.FieldPath,
		Err:   fmt.Errorf("%w: %s", keys.ErrKeyAlreadyExists, long),
	}}}
	// From the algorithm field to the button of the RSA form.
	toButton := stepKeys(strings.Fields(strings.Repeat("down ", 8))...)

	checkFrameModes(t, []frameMode{
		{"list", with()},
		{"list without agent", refresh},
		{"list with an agent error", with(longAgentError, keysStepExpect("Name"))},
		{"list at the end", with(stepKeys("G"))},
		{"filter typing", with(stepKeys("/"), stepType("service_number_1"))},
		{"filter kept", with(stepKeys("/"), stepType("service_number_1"), stepKeys("enter"))},
		{"filter without matches", with(stepKeys("/"), stepType("zzzz"), keysStepExpect("no keys match"))},
		{"no keys", stepThen(noKeys, keysStepExpect("press a to create one"))},
		{"help", with(stepKeys("?"), keysStepExpect("import a key"))},
		{"delete question", with(stepKeys("down", "d"), keysStepExpect("delete id_deploy_key_for_service_number_01"))},
		{"new key", with(stepKeys("a"), keysStepExpect("will create"))},
		{"new key rsa with error", with(stepKeys("a", "right"), toButton, stepKeys("enter"), keysStepExpect("enter a passphrase"))},
		{"new key busy", with(stepKeys("a"), keysStepMsg(busyMsg{label: "generating key", token: 1}), keysStepExpect("generating key"))},
		{"import", with(stepKeys("i"), keysStepExpect("will copy to"))},
		{"import long path", with(stepKeys("i"), stepType(long), keysStepExpect("id_ed25519_backup_2019"))},
		{"import with error", with(stepKeys("i"), stepType(long), keysStepMsg(taken), keysStepExpect("already exists"))},
	})
}
