package ui

// Unusual text in every place a user or a file puts text: wide, combining and
// right-to-left text, emoji clusters, control characters and very long values.

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

// edgeCut returns at most n bytes of s without splitting a rune.
func edgeCut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

type edgeVariant struct {
	name string
	text string // one line, may hold spaces
}

func edgeVariants() []edgeVariant {
	return []edgeVariant{
		{"cjk", strings.Repeat("密钥部署服务器生产环境", 6)},
		{"selector emoji", strings.Repeat("⚠️❤️✔️ℹ️ ", 8)},
		{"emoji clusters", strings.Repeat("🔑🚀👨‍👩‍👧‍👦🇺🇦👍🏽1️⃣", 6)},
		{"combining", strings.Repeat("é̂ȧ̧", 30)},
		{"rtl", strings.Repeat("مفتاح النشر למפתח ", 5)},
		{"long", strings.Repeat("abcdefghij", 40)},
		{"long words", strings.Repeat("a deploy key for the build server ", 12)},
	}
}

// edgeNoSpace is s for fields that split on spaces: host patterns, known_hosts
// names, file names.
func edgeNoSpace(s string) string { return strings.ReplaceAll(strings.TrimSpace(s), " ", ".") }

// edgeContentWorld puts text in every place a screen draws: key file names,
// comments, tags and notes, host patterns, config values and comments,
// known_hosts hosts and comments, backup names.
func edgeContentWorld(t *testing.T, text string) (edgeWorld, map[string]storage.KeyMetadata) {
	t.Helper()
	w := edgeNewWorld(t, "")
	name := edgeCut(edgeNoSpace(text), 200)
	w.key(t, "aaa_"+name, text)
	w.key(t, "bbb_plain", text)
	w.write(t, "ccc_"+edgeCut(name, 80)+".pub", "not a key\n")
	w.write(t, ".tmp-"+edgeCut(name, 100), "half\n")
	cfg := fmt.Sprintf("# %s\nHost %s\n    HostName %s # %s\n    User %s\n    # %s\n    %s value\n"+
		"    IdentityFile %s/aaa_%s\n    Port 70000\n\nHost short\n    ProxyCommand %s\n",
		text, edgeNoSpace(text), edgeNoSpace(edgeCut(text, 30)), text, edgeNoSpace(text), text,
		edgeNoSpace(edgeCut(text, 120)), w.sshDir, name, text)
	w.write(t, "config", cfg)
	w.write(t, "known_hosts", fmt.Sprintf("%s %s %s\n%s,%s,extra.example %s %s\n",
		edgeNoSpace(text), edgeHostKey, text, edgeNoSpace(text), edgeNoSpace(text), edgeHostKey, text))
	if err := writeDummyBackups(w.vaultDir+"/backups", edgeCut(name, 200)+".tar.age"); err != nil {
		t.Fatal(err)
	}

	meta := map[string]storage.KeyMetadata{}
	for _, key := range w.open(t, 80, 24, nil).keys {
		if key.Fingerprint != "" {
			meta[key.Fingerprint] = storage.KeyMetadata{
				Fingerprint: key.Fingerprint,
				Tags:        []string{"work", text},
				Note:        strings.Repeat(text+"\n", 30),
			}
		}
	}
	return w, meta
}

// edgeContentModes are the modes that draw what files hold.
func edgeContentModes() []edgeMode {
	want := []string{"keys", "keys end", "keys delete question", "detail", "detail delete question",
		"detail rotate form", "detail meta form", "detail meta note", "audit", "audit end",
		"audit leftover question", "config", "config end", "config params", "config rename",
		"config duplicate", "config edit value", "config add param", "config delete question",
		"known hosts", "known hosts end", "known hosts details", "known hosts forget question", "backup",
		"backup restore question", "agent form"}
	var out []edgeMode
	for _, m := range edgeModes() {
		if slices.Contains(want, m.name) {
			out = append(out, m)
		}
	}
	return out
}

// edgeFound groups what goes wrong by its kind, so one fault is not reported
// once per size and mode.
type edgeFound map[string][]string

func (f edgeFound) add(kind, where string) {
	switch {
	case len(f[kind]) < 4:
		f[kind] = append(f[kind], where)
	case len(f[kind]) == 4:
		f[kind] = append(f[kind], "...")
	}
}

func (f edgeFound) report(t *testing.T) {
	t.Helper()
	kinds := make([]string, 0, len(f))
	for kind := range f {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	for _, kind := range kinds {
		t.Errorf("%s: %s", kind, strings.Join(f[kind], "; "))
	}
}

// edgeKind is an edgeFrame finding without its row and text.
func edgeKind(problem string) string {
	switch {
	case strings.Contains(problem, "columns"):
		return "too wide"
	case strings.Contains(problem, "rows, want"):
		return "wrong height"
	case strings.Contains(problem, "control character"):
		return "control character"
	}
	return problem
}

func TestEdge_UnusualContentFits(t *testing.T) {
	for _, v := range edgeVariants() {
		t.Run(v.name, func(t *testing.T) {
			w, meta := edgeContentWorld(t, v.text)
			found := edgeFound{}
			for _, size := range [][2]int{{80, 24}, {140, 40}} {
				for _, mode := range edgeContentModes() {
					m := mode.do(t, w.open(t, size[0], size[1], meta))
					for _, bad := range edgeFrame(m, size[0], size[1]) {
						found.add(mode.name+" / "+edgeKind(bad), fmt.Sprintf("%dx%d", size[0], size[1]))
					}
					if mode.cursor && !edgeFocusShows(m) {
						found.add(mode.name+" / no cursor", fmt.Sprintf("%dx%d", size[0], size[1]))
					}
				}
			}
			found.report(t)
		})
	}
}

// Text from files must never reach the terminal with control characters in it.
func TestEdge_ControlCharactersAreStripped(t *testing.T) {
	// Escapes, a carriage return, a bell, a C1 control and an OSC hyperlink.
	const evil = "\x1b[31mred\x1b[0m\x07\r\x0b\x0c\u0085\x1b]8;;http://example.invalid\x1b\\link\x1b]8;;\x1b\\tail"
	// NTFS takes no control characters in a name.
	name := func(plain, more string) string {
		if runtime.GOOS == "windows" {
			return plain
		}
		return plain + more
	}
	w := edgeNewWorld(t, "")
	w.key(t, "plain", evil)
	w.key(t, name("odd", "\x1b[2J\rname"), "c")
	w.write(t, name(".tmp-1", "\x1b[5m"), "x")
	w.write(t, "config", "# "+evil+"\nHost a"+evil+"\n    HostName h"+evil+"\n    User u"+evil+
		"\n    # "+evil+"\n    IdentityFile /nonexistent/"+evil+"\n    Port "+evil+"\n\nHost b\n    "+evil+" v\n")
	w.write(t, "known_hosts", "h\x1b[31m.example "+edgeHostKey+" "+evil+"\n")
	if err := writeDummyBackups(w.vaultDir+"/backups", name("b", "\x1b[31m\r")+".tar.age"); err != nil {
		t.Fatal(err)
	}
	meta := map[string]storage.KeyMetadata{}
	for _, key := range w.open(t, 80, 24, nil).keys {
		if key.Fingerprint != "" {
			meta[key.Fingerprint] = storage.KeyMetadata{Fingerprint: key.Fingerprint, Tags: []string{evil}, Note: evil + "\n" + evil}
		}
	}

	found := edgeFound{}
	for _, size := range [][2]int{{80, 24}, {140, 40}} {
		for _, mode := range edgeContentModes() {
			m := mode.do(t, w.open(t, size[0], size[1], meta))
			for _, bad := range edgeFrame(m, size[0], size[1]) {
				found.add(mode.name+" / "+edgeKind(bad), fmt.Sprintf("%dx%d %s", size[0], size[1], bad))
			}
			// stripANSI removes only styling, so any escape left came from a file.
			if strings.Contains(stripANSI(m.View()), "\x1b") {
				found.add(mode.name+" / escape", fmt.Sprintf("%dx%d", size[0], size[1]))
			}
		}
	}
	found.report(t)
}

func TestEdge_ShortAndVeryLongNames(t *testing.T) {
	for _, name := range []string{"k", strings.Repeat("n", 220)} {
		w := edgeNewWorld(t, "")
		w.key(t, name, "c")
		w.write(t, "config", "Host "+name+"\n    IdentityFile "+w.sshDir+"/"+name+"\n    HostName "+name+"\n")
		w.write(t, "known_hosts", name+" "+edgeHostKey+"\n")
		for _, size := range [][2]int{{80, 24}, {140, 40}} {
			for _, mode := range edgeContentModes() {
				if mode.name == "audit leftover question" {
					continue
				}
				m := mode.do(t, w.open(t, size[0], size[1], nil))
				for _, bad := range edgeFrame(m, size[0], size[1]) {
					t.Errorf("%d-char name, %dx%d %s: %s", len(name), size[0], size[1], mode.name, bad)
				}
			}
		}
	}
}
