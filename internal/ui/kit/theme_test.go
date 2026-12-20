package kit

import (
	"reflect"
	"strings"
	"testing"
)

// Every theme sets every role: an empty colour renders as the terminal's
// default and would quietly make a badge or the selection invisible. A Terminal
// theme means that for its text, but still needs the fills and what is on them.
func TestThemes_SetEveryRole(t *testing.T) {
	seen := map[string]bool{}
	for _, tm := range Themes {
		if tm.Name == "" || seen[tm.Name] {
			t.Errorf("theme name %q is empty or repeated", tm.Name)
		}
		seen[tm.Name] = true
		v := reflect.ValueOf(tm)
		for i := range v.NumField() {
			name := v.Type().Field(i).Name
			isFill := strings.HasSuffix(name, "Bg") && name != "SelBg" ||
				strings.HasPrefix(name, "Score") || name == "OnAccent"
			if v.Field(i).String() == "" && (!tm.Terminal || isFill) {
				t.Errorf("theme %s: %s is not set", tm.Name, name)
			}
		}
		if tm.Selection().GetReverse() != tm.Terminal {
			t.Errorf("theme %s: a Terminal theme reverses the selection, any other fills it", tm.Name)
		}
	}
}

// A prefs file may name a theme this build does not have; that falls back to
// the default rather than to an empty palette.
func TestNamed_FallsBackToDefault(t *testing.T) {
	if got := Named("nope"); got.Name != Themes[0].Name {
		t.Errorf("Named(nope) = %q, want %q", got.Name, Themes[0].Name)
	}
	if got := Named("default"); got.Name != "default" {
		t.Errorf("Named(default) = %q", got.Name)
	}
}
