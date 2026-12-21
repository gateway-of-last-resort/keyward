package kit

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFitRight(t *testing.T) {
	cases := []struct {
		name string
		s    string
		n    int
		want string
	}{
		{"fits exactly", "82.70.50.109", 12, "82.70.50.109"},
		{"shorter than n", "60", 12, "60"},
		{"truncated", "/Users/weiqur/.ssh/some-really-long-identity-file", 12, "/Users/weiq…"},
		{"n too small returns input", "value", 1, "value"},
		{"empty", "", 12, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FitRight(tc.s, tc.n)
			if got != tc.want {
				t.Fatalf("FitRight(%q, %d) = %q, want %q", tc.s, tc.n, got, tc.want)
			}
			if tc.n > 1 && len([]rune(got)) > tc.n {
				t.Fatalf("result %q exceeds width %d", got, tc.n)
			}
		})
	}
}

func TestWrap(t *testing.T) {
	cases := []struct {
		in    string
		width int
		want  []string
	}{
		{"one two three", 7, []string{"one two", "three"}},
		{"abcdefghij", 4, []string{"abcd", "efgh", "ij"}},
		{"a\n\nb", 10, []string{"a", "", "b"}},
		{"", 5, []string{""}},
	}
	for _, c := range cases {
		got := Wrap(c.in, c.width)
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("Wrap(%q, %d) = %q, want %q", c.in, c.width, got, c.want)
		}
	}
}

func TestDisplayPath(t *testing.T) {
	sep := string(filepath.Separator)
	home := sep + "home" + sep + "me"
	cases := map[string]string{
		home:                             "~",
		home + sep + ".ssh" + sep + "id": "~" + sep + ".ssh" + sep + "id",
		home + "x" + sep + "id":          home + "x" + sep + "id",
		sep + "etc" + sep + "ssh":        sep + "etc" + sep + "ssh",
		"":                               "",
	}
	for in, want := range cases {
		if got := displayPathFrom(home, in); got != want {
			t.Errorf("displayPathFrom(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRelPath(t *testing.T) {
	dir := t.TempDir()
	if got := RelPath(dir, filepath.Join(dir, "id_ed25519")); got != "id_ed25519" {
		t.Errorf("inside the dir: %q", got)
	}
	if got := RelPath(dir, filepath.Join(dir, "sub", "k")); got != filepath.Join("sub", "k") {
		t.Errorf("in a subdir: %q", got)
	}
	out := filepath.Join(filepath.Dir(dir), "elsewhere")
	if got := RelPath(dir, out); got != DisplayPath(out) {
		t.Errorf("outside the dir: %q, want %q", got, DisplayPath(out))
	}
}

func TestValueHelpers(t *testing.T) {
	if Dash("") != "-" || Dash("x") != "x" || None("") != "none" {
		t.Error("Dash/None")
	}
	if YesNo(true, false) != "-" || YesNo(true, true) != "yes" || YesNo(false, true) != "no" {
		t.Error("YesNo")
	}
}

// The Fit and Pad helpers count terminal cells: CJK and emoji take two.
func TestText_CountsCells(t *testing.T) {
	wide := "密钥部署服务器🔑🔑"
	for _, n := range []int{1, 2, 3, 7, 10, 18, 40} {
		if got := Width(FitRight(wide, n)); got > max(n, 1) && n > 1 {
			t.Errorf("FitRight(%d) is %d cells", n, got)
		}
		if got := Width(FitLeft(wide, n)); got > max(n, 1) && n > 1 {
			t.Errorf("FitLeft(%d) is %d cells", n, got)
		}
		if got := Width(Pad(wide, n)); got != n {
			t.Errorf("Pad(%d) is %d cells", n, got)
		}
		for _, line := range Wrap(wide+" "+wide, max(n, 2)) {
			if Width(line) > max(n, 2) {
				t.Errorf("Wrap(%d) gave a %d-cell line %q", n, Width(line), line)
			}
		}
	}
	if got := FitLeft("~/.ssh/密钥", 6); !strings.HasSuffix(got, "密钥") {
		t.Errorf("FitLeft keeps the tail: %q", got)
	}
}

func TestFitMiddle(t *testing.T) {
	s := "delete id_ed25519 from ~/very/long/directory/name/that/goes/on? This cannot be undone"
	for _, n := range []int{20, 40, 60} {
		got := FitMiddle(s, n)
		if Width(got) > n || !strings.HasSuffix(got, "undone") || !strings.HasPrefix(got, "delete") || !strings.Contains(got, "…") {
			t.Errorf("FitMiddle(%d) = %q", n, got)
		}
	}
	if FitMiddle("short", 10) != "short" {
		t.Error("a string that fits is left alone")
	}
}

// Wrap goes over a long word once: a 2 MB known_hosts line must not stall the
// UI. Cutting it a line at a time took seconds at this size.
func TestWrap_LongWordIsLinear(t *testing.T) {
	word := strings.Repeat("abcdefgh", 64<<10) // 512 KB, no spaces
	start := time.Now()
	lines := Wrap(word, 70)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("wrapping a 512 KB word took %v", d)
	}
	if len(lines) != (len(word)+69)/70 || strings.Join(lines, "") != word {
		t.Fatalf("got %d lines, want %d, joined back equal = %v", len(lines), (len(word)+69)/70, strings.Join(lines, "") == word)
	}
}

// Only whole paths in a sentence are shortened, quoted components included, so
// a suggested command still works when it is pasted.
func TestShortenHome(t *testing.T) {
	sep := string(filepath.Separator)
	home := sep + "home" + sep + "u"
	ssh := home + sep + ".ssh" + sep
	for in, want := range map[string]string{
		"mv " + ssh + "a.pre-restore " + ssh + "a": "mv ~" + sep + ".ssh" + sep + "a.pre-restore ~" + sep + ".ssh" + sep + "a",
		"rm " + ssh + "'work laptop'":              "rm ~" + sep + ".ssh" + sep + "'work laptop'",
		"rm " + sep + "mnt" + ssh + "a":            "rm " + sep + "mnt" + ssh + "a",
		"rm " + home + "2" + sep + "a":             "rm " + home + "2" + sep + "a",
		"no path here":                             "no path here",
	} {
		if got := shortenHomeIn(home, in); got != want {
			t.Errorf("shortenHomeIn(%q) = %q, want %q", in, got, want)
		}
	}
}
