package kit

import (
	"path/filepath"
	"strings"
	"testing"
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
