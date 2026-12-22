package ui

// Empty, single and large lists on every screen, the footer under them, and the
// files behind them in unusual states.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// edgeListKeys are the keys that act on a list or its selection.
var edgeListKeys = []string{"up", "down", "k", "j", "g", "G", "pgup", "pgdown", "ctrl+u", "ctrl+d",
	"enter", "esc", "d", "c", "C", "A", "r", "e", "t", "J", "K", "s", "y", "n"}

func TestEdge_EmptyListsIgnoreKeys(t *testing.T) {
	w := edgeNewWorld(t, "")
	for _, tab := range tabScreens {
		for _, size := range [][2]int{{80, 24}, {140, 40}} {
			m := edgeGo(w.open(t, size[0], size[1], nil), tab)
			edgeAssertFrame(t, m, size[0], size[1], tabLabels[tab])
			for _, key := range edgeListKeys {
				m = edgeKeys(t, m, key)
				edgeAssertFrame(t, m, size[0], size[1], tabLabels[tab]+" after "+key)
				// Close what a key may have opened so the next one meets the tab.
				if m.confirm != nil {
					m = edgeKeys(t, m, "n")
				}
				for len(m.layers[m.active]) > 0 {
					m = edgeKeys(t, m, "esc")
				}
				if m.active != tab {
					t.Errorf("%s: %q left the tab", tabLabels[tab], key)
					m = edgeGo(m, tab)
				}
				if m.top().capturing() {
					m = edgeKeys(t, m, "esc")
				}
			}
		}
	}
}

func TestEdge_FilterOnEmptyList(t *testing.T) {
	w := edgeNewWorld(t, "")
	for _, tab := range []Screen{ScreenKeys, ScreenAudit, ScreenConfig, ScreenKnownHosts} {
		m := edgeKeys(t, edgeGo(w.open(t, 80, 24, nil), tab), "/")
		m = edgeType(t, m, "anything")
		edgeAssertFrame(t, m, 80, 24, tabLabels[tab]+" typing")
		m = edgeKeys(t, m, "enter", "enter", "G", "esc", "esc")
		edgeAssertFrame(t, m, 80, 24, tabLabels[tab]+" after")
		if m.top().capturing() || len(m.layers[m.active]) != 0 {
			t.Errorf("%s: esc did not close the filter", tabLabels[tab])
		}
	}
}

// edgeBig is a world with so many keys, host blocks, known_hosts lines and
// backups.
func edgeBig(t *testing.T, nkeys, hosts, lines, backups int) edgeWorld {
	t.Helper()
	w := edgeNewWorld(t, "")
	for i := range nkeys {
		w.key(t, fmt.Sprintf("key_%04d", i), "c")
	}
	var cfg strings.Builder
	for i := range hosts {
		fmt.Fprintf(&cfg, "Host host-%03d\n    HostName 10.0.%d.%d\n    User u%d\n    Port 70000\n\n", i, i/250, i%250, i)
	}
	w.write(t, "config", cfg.String())
	var kh strings.Builder
	for i := range lines {
		fmt.Fprintf(&kh, "h%05d.example %s\n", i, edgeHostKey)
	}
	if lines > 0 {
		w.write(t, "known_hosts", kh.String())
	}
	var names []string
	for i := range backups {
		names = append(names, fmt.Sprintf("2026-01-01_%02d-%02d-%02d.tar.age", i/3600, i/60%60, i%60))
	}
	if backups > 0 {
		if err := writeDummyBackups(w.vaultDir+"/backups", names...); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

func TestEdge_SingleEntries(t *testing.T) {
	w := edgeBig(t, 1, 1, 1, 1)
	for _, size := range [][2]int{{80, 24}, {400, 120}} {
		for _, tab := range tabScreens {
			m := edgeGo(w.open(t, size[0], size[1], nil), tab)
			edgeAssertFrame(t, m, size[0], size[1], tabLabels[tab])
			start := edgeSelected(m)
			m = edgeKeys(t, m, "down", "down", "G", "pgdown", "up", "g", "pgup")
			edgeAssertFrame(t, m, size[0], size[1], tabLabels[tab]+" after moving")
			if tab != ScreenSettings && edgeSelected(m) != start {
				t.Errorf("%s: moving over one row changed the selection", tabLabels[tab])
			}
		}
	}
}

func TestEdge_HugeLists(t *testing.T) {
	w := edgeBig(t, 200, 200, 2000, 200)
	m := w.open(t, 80, 24, nil)
	for _, tab := range []Screen{ScreenKeys, ScreenAudit, ScreenConfig, ScreenKnownHosts, ScreenBackup} {
		m := edgeGo(m, tab)
		start := time.Now()
		for _, key := range []string{"down", "down", "G", "up", "pgup", "pgdown", "g", "G"} {
			m = edgeKeys(t, m, key)
			edgeAssertFrame(t, m, 80, 24, tabLabels[tab]+" "+key)
			if !strings.Contains(m.View(), "▎") {
				t.Errorf("%s after %q: the selected row is off screen", tabLabels[tab], key)
			}
		}
		if per := time.Since(start) / 8; !edgeRace && runtime.GOOS != "windows" && per > 150*time.Millisecond {
			t.Errorf("%s: %v per key press and frame", tabLabels[tab], per)
		}
	}
}

func TestEdge_KnownHostsFiles(t *testing.T) {
	manyHosts := strings.Repeat("a.example,", 20000) + "z.example " + edgeHostKey + "\n"
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, w edgeWorld)
		want  string
	}{
		{"missing", func(*testing.T, edgeWorld) {}, "no known_hosts entries"},
		{"empty", func(t *testing.T, w edgeWorld) { w.write(t, "known_hosts", "") }, "no known_hosts entries"},
		{"only comments", func(t *testing.T, w edgeWorld) { w.write(t, "known_hosts", "# nothing\n\n") }, "no known_hosts entries"},
		{"unreadable", func(t *testing.T, w edgeWorld) {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				t.Skip("file modes cannot make a file unreadable here")
			}
			p := w.write(t, "known_hosts", "h.example "+edgeHostKey+"\n")
			if err := os.Chmod(p, 0); err != nil {
				t.Fatal(err)
			}
		}, "known_hosts cannot be read"},
		{"directory", func(t *testing.T, w edgeWorld) {
			if err := os.Mkdir(filepath.Join(w.sshDir, "known_hosts"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "known_hosts cannot be read"},
		{"many hosts on a line", func(t *testing.T, w edgeWorld) { w.write(t, "known_hosts", manyHosts) }, "a.example"},
		{"binary junk", func(t *testing.T, w edgeWorld) { w.write(t, "known_hosts", "\x00\x01\x02\xff\xfe junk\n") }, "no known_hosts entries"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := edgeNewWorld(t, "")
			tc.setup(t, w)
			for _, size := range [][2]int{{80, 24}, {140, 40}} {
				m := edgeGo(w.open(t, size[0], size[1], nil), ScreenKnownHosts)
				for _, key := range []string{"", "down", "G", "enter", "c", "esc", "d", "n", "/", "a", "enter", "esc", "esc"} {
					start := time.Now()
					if key != "" {
						m = edgeKeys(t, m, key)
					}
					edgeAssertFrame(t, m, size[0], size[1], tc.name+" "+key)
					if d := time.Since(start); d > time.Second && !edgeRace {
						t.Errorf("%q took %v", key, d)
					}
				}
				if !strings.Contains(edgeText(m), tc.want) {
					t.Errorf("%dx%d: %q is not shown:\n%s", size[0], size[1], tc.want, strings.Join(edgePlain(m), "\n"))
				}
			}
		})
	}
}

func TestEdge_KnownHostsUnreadableReportsReason(t *testing.T) {
	w := edgeNewWorld(t, "")
	if err := os.Mkdir(filepath.Join(w.sshDir, "known_hosts"), 0o700); err != nil {
		t.Fatal(err)
	}
	m := edgePress(t, w.open(t, 80, 24, nil), "4")
	if m.status.level != statusError || m.status.text == "" {
		t.Errorf("no error message for an unreadable known_hosts, status %+v", m.status)
	}
}

func TestEdge_ConfigFiles(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string // "" with missing set writes nothing
		want string
	}{
		{"missing", "", "no config at"},
		{"empty", "", "no hosts yet"},
		{"only comments", "# a\n# b\n", "no hosts yet"},
		{"global only", "Port 99999\nUser x\n", "before the first Host"},
		{"no final newline", "Host a\n    User x", "User"},
		{"one long line", "Host a\n    ProxyCommand " + strings.Repeat("x", 1<<20) + "\n", "ProxyCommand"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, size := range [][2]int{{80, 24}, {140, 40}} {
				// A new world per size: "a" below creates a missing config.
				w := edgeNewWorld(t, "")
				if tc.name != "missing" {
					w.write(t, "config", tc.body)
				}
				m := edgeGo(w.open(t, size[0], size[1], nil), ScreenConfig)
				edgeAssertFrame(t, m, size[0], size[1], tc.name)
				if !strings.Contains(edgeText(m), tc.want) {
					t.Errorf("%dx%d: %q is not shown:\n%s", size[0], size[1], tc.want, strings.Join(edgePlain(m), "\n"))
				}
				for _, key := range []string{"down", "G", "enter", "down", "G", "esc", "d", "n", "r", "esc", "C", "esc", "/", "a", "esc"} {
					m = edgeKeys(t, m, key)
					edgeAssertFrame(t, m, size[0], size[1], tc.name+" "+key)
				}
			}
		})
	}
}

// The footer is "1-11 of 43" with an en dash.
var edgeFooterRe = regexp.MustCompile("(\\d+)\u2013(\\d+) of (\\d+)")

// edgeFooterProblem compares the footer with the rows matched by row, a pattern
// whose first group is the number of the item on a line.
func edgeFooterProblem(m Model, row *regexp.Regexp, n int) string {
	shown := 0
	var footer []string
	for _, line := range edgePlain(m) {
		if f := edgeFooterRe.FindStringSubmatch(line); f != nil {
			footer = f
		}
		if row.MatchString(line) {
			shown++
		}
	}
	switch {
	case shown == n && footer != nil:
		return "all rows show and there is a footer " + footer[0]
	case shown == n:
		return ""
	case footer == nil:
		return fmt.Sprintf("%d of %d rows show and there is no footer", shown, n)
	}
	from, _ := strconv.Atoi(footer[1])
	to, _ := strconv.Atoi(footer[2])
	of, _ := strconv.Atoi(footer[3])
	if of != n || to-from+1 != shown {
		return fmt.Sprintf("footer %q over %d rows of %d", footer[0], shown, n)
	}
	return ""
}

func TestEdge_ListFooters(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tab   Screen
		world func(t *testing.T, n int) edgeWorld
		row   string
		open  []string
	}{
		{"keys", ScreenKeys, func(t *testing.T, n int) edgeWorld { return edgeBig(t, n, 0, 0, 0) }, `[▎ ] key_\d{4}`, nil},
		{"hosts", ScreenConfig, func(t *testing.T, n int) edgeWorld { return edgeBig(t, 0, n, 0, 0) }, `[▎ ] host-\d{3}`, nil},
		{"known hosts", ScreenKnownHosts, func(t *testing.T, n int) edgeWorld { return edgeBig(t, 0, 0, n, 0) }, `[▎ ] h\d{5}\.`, nil},
		{"backups", ScreenBackup, func(t *testing.T, n int) edgeWorld { return edgeBig(t, 0, 0, 0, n) }, `[▎ ] 2026-01-01_`, nil},
		{"parameters", ScreenConfig, func(t *testing.T, n int) edgeWorld {
			w := edgeNewWorld(t, "")
			body := "Host one\n"
			for i := range n {
				body += fmt.Sprintf("    LocalForward %d localhost:80\n", 8000+i)
			}
			w.write(t, "config", body)
			return w
		}, `LocalForward\s+\d{4}`, []string{"enter"}},
	} {
		row := regexp.MustCompile(tc.row)
		// Around the number of rows an 80x24 frame has for each of these lists.
		for n := 11; n <= 17; n++ {
			m := edgeKeys(t, edgeGo(tc.world(t, n).open(t, 80, 24, nil), tc.tab), tc.open...)
			for _, key := range []string{"", "G", "up", "pgup", "pgdown", "g"} {
				if key != "" {
					m = edgeKeys(t, m, key)
				}
				what := fmt.Sprintf("%s, %d items, after %q", tc.name, n, key)
				edgeAssertFrame(t, m, 80, 24, what)
				if p := edgeFooterProblem(m, row, n); p != "" {
					t.Errorf("%s: %s", what, p)
				}
			}
			for _, h := range []int{40, 24, 31, 24} {
				m = edgeResize(edgeKeys(t, m, "G"), 80, h)
				if p := edgeFooterProblem(m, row, n); p != "" {
					t.Errorf("%s, %d items at height %d: %s", tc.name, n, h, p)
				}
				if !strings.Contains(m.View(), "▎") {
					t.Errorf("%s, %d items at height %d: the selected row is off screen", tc.name, n, h)
				}
			}
		}
	}
}

func TestEdge_FooterUnderAFilter(t *testing.T) {
	row := regexp.MustCompile(`[▎ ] key_\d{4}`)
	m := edgeGo(edgeBig(t, 25, 0, 0, 0).open(t, 80, 24, nil), ScreenKeys)
	for _, tc := range []struct {
		query string
		n     int
	}{{"key_000", 10}, {"key_00", 25}, {"key_002", 5}} {
		f := edgeType(t, edgeKeys(t, m, "/"), tc.query)
		for _, mode := range []string{"typing", "applied"} {
			if mode == "applied" {
				f = edgeKeys(t, f, "enter")
			}
			edgeAssertFrame(t, f, 80, 24, tc.query+" "+mode)
			if p := edgeFooterProblem(f, row, tc.n); p != "" {
				t.Errorf("%q %s: %s", tc.query, mode, p)
			}
		}
	}
}
