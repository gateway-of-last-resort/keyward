package ui

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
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

func TestKeys_SearchFilters(t *testing.T) { // §4.4
	m := newKeyListModel(keyFixture(), nil, "")
	m.searching = true
	m, _ = m.update(k("rsa"))
	vis := m.visible()
	if len(vis) != 1 || !strings.HasSuffix(vis[0].key.PrivateKeyPath, "id_rsa") {
		t.Fatalf("search 'rsa' should leave only id_rsa; got %d items", len(vis))
	}
}

// §4.5: backspace deletes whole runes (UTF-8), never panics on multibyte input.
func TestKeys_SearchBackspaceByRune(t *testing.T) {
	m := newKeyListModel(keyFixture(), nil, "")
	m.searching = true
	m, _ = m.update(k("rs😀"))
	if m.query != "rs😀" {
		t.Fatalf("query after typing = %q", m.query)
	}
	m, _ = m.update(k("backspace"))
	if m.query != "rs" {
		t.Fatalf("after one backspace = %q, want %q", m.query, "rs")
	}
	m, _ = m.update(k("backspace"))
	if m.query != "r" {
		t.Fatalf("after two backspaces = %q, want %q", m.query, "r")
	}
}

func TestKeys_SearchEscClearsEnterKeeps(t *testing.T) { // §4.6
	// Enter exits search but keeps the filter.
	m := newKeyListModel(keyFixture(), nil, "")
	m.searching = true
	m, _ = m.update(k("rsa"))
	m, _ = m.update(k("enter"))
	if m.searching || m.query != "rsa" {
		t.Fatalf("enter should keep filter: searching=%v query=%q", m.searching, m.query)
	}
	// Esc clears the filter entirely.
	m, _ = m.update(k("esc"))
	if m.query != "" {
		t.Fatalf("esc should clear filter; query=%q", m.query)
	}
	if len(m.visible()) != 2 {
		t.Fatalf("after clear, all keys visible; got %d", len(m.visible()))
	}
}

// §4.9: 'i' opens an inline import prompt; typing edits the path, esc cancels.
func TestKeys_ImportModeToggle(t *testing.T) {
	m := newKeyListModel(keyFixture(), nil, "/tmp/ssh")
	m, _ = m.update(k("i"))
	if !m.importing {
		t.Fatal("'i' should enter import mode")
	}
	m, _ = m.update(k("key"))
	if m.importPath != "key" {
		t.Fatalf("import path = %q, want %q", m.importPath, "key")
	}
	m, _ = m.update(k("esc"))
	if m.importing || m.importPath != "" {
		t.Fatalf("esc should cancel import: importing=%v path=%q", m.importing, m.importPath)
	}
}

// Enter with an empty path just closes the prompt without running a command.
func TestKeys_ImportEmptyPathCancels(t *testing.T) {
	m := newKeyListModel(keyFixture(), nil, "/tmp/ssh")
	m, _ = m.update(k("i"))
	m, cmd := m.update(k("enter"))
	if m.importing {
		t.Fatal("enter should exit import mode")
	}
	if cmd != nil {
		t.Fatalf("empty path should not trigger a command; got %T", runCmd(cmd))
	}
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
			wantName: "/home/u/.ssh/id_junk",
		},
		{
			name: "public only",
			key: keys.Key{
				PublicKeyPath: "/home/u/.ssh/id_orphan.pub",
				IsPublicOnly:  true,
				Algorithm:     "ssh-ed25519",
				BitSize:       256,
			},
			wantName: "/home/u/.ssh/id_orphan.pub",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list := newKeyListModel([]keys.Key{tt.key}, nil, "/home/u/.ssh")
			list.width, list.height = 120, 20
			if out := list.view(); !strings.Contains(out, tt.wantName) {
				t.Errorf("list row must be named %q", tt.wantName)
			}

			// Searching by name must find it too, not just by comment or algorithm.
			list.query = filepath.Base(tt.wantName)
			if got := len(list.visible()); got != 1 {
				t.Errorf("search by name matched %d rows, want 1", got)
			}

			detail := newKeyDetailModel(tt.key, nil, nil, false)
			detail.width, detail.height = 120, 30
			out := detail.view()
			// Assert on the heading line alone: the path fields further down also
			// contain the filename, so a whole-output match would pass even when the
			// heading is empty.
			heading := strings.SplitN(out, "\n", 2)[0]
			if !strings.Contains(heading, tt.wantName) {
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
// the key list and the detail screen must strip control characters.
func TestKeys_StripControlCharsFromDiskStrings(t *testing.T) {
	hostile := "evil\x1b]52;c;cm0gLXJmIH4=\x07\u009b2J"
	key := keys.Key{
		PrivateKeyPath: "/ssh/id_" + hostile, PublicKeyPath: "/ssh/id_" + hostile + ".pub",
		Algorithm: "ssh-ed25519", Fingerprint: "SHA256:x", Comment: hostile,
	}
	results := []audit.AuditResult{{
		KeyPath: key.IdentityPath(), Severity: audit.Critical, Category: audit.CategoryKey,
		Message: "Permissions must be 0600", Fix: "chmod 600 " + key.PrivateKeyPath,
	}}

	list := newKeyListModel([]keys.Key{key}, results, "/ssh")
	list.width, list.height = 160, 20
	detail := newKeyDetailModel(key, results, nil, false)
	detail.width, detail.height = 160, 40

	for name, out := range map[string]string{"list": list.view(), "detail": detail.view()} {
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
// The window used to be recomputed from the cursor on every frame, so once the
// cursor went below the screen it stayed pinned to the bottom row and moving up
// scrolled the list instead of moving the cursor.
func TestKeys_ScrollMovesOnlyAtEdges(t *testing.T) {
	var ks []keys.Key
	for i := range 30 {
		ks = append(ks, keys.Key{PublicKeyPath: fmt.Sprintf("/ssh/k%02d.pub", i), IsPublicOnly: true})
	}
	m := Model{active: ScreenKeys, keys: ks, sshDir: "/ssh", width: 120, height: 25}
	m.keyList = newKeyListModel(ks, nil, "/ssh")
	m = m.propagateSize()
	rows := m.keyList.listRows()

	press := func(key string, n int) {
		for range n {
			next, _ := m.Update(k(key))
			m = next.(Model)
		}
	}
	firstRow := func() string {
		for _, line := range strings.Split(m.keyList.view(), "\n") {
			if i := strings.Index(line, "/ssh/k"); i >= 0 {
				return line[i : i+len("/ssh/k00")]
			}
		}
		return ""
	}

	press("down", rows+5) // cursor below the first screen: the window follows
	wantTop := fmt.Sprintf("/ssh/k%02d", rows+5-rows+1)
	if got := firstRow(); got != wantTop {
		t.Fatalf("after scrolling down the first row = %s, want %s", got, wantTop)
	}

	press("up", rows-1) // back up to the top edge: the cursor moves, the list stays
	if got := firstRow(); got != wantTop {
		t.Errorf("moving up inside the window scrolled it: first row %s, want %s", got, wantTop)
	}

	press("up", 1) // one more crosses the top edge: now it scrolls by one
	if got, want := firstRow(), fmt.Sprintf("/ssh/k%02d", rows+5-rows); got != want {
		t.Errorf("crossing the top edge: first row %s, want %s", got, want)
	}
}
