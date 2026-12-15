package ui

import (
	"reflect"
	"testing"
)

// Every theme sets every role: an empty colour renders as the terminal's
// default and would quietly make a badge or the selection invisible.
func TestThemes_SetEveryRole(t *testing.T) {
	seen := map[string]bool{}
	for _, tm := range themes {
		if tm.Name == "" || seen[tm.Name] {
			t.Errorf("theme name %q is empty or repeated", tm.Name)
		}
		seen[tm.Name] = true
		v := reflect.ValueOf(tm)
		for i := range v.NumField() {
			if v.Field(i).String() == "" {
				t.Errorf("theme %s: %s is not set", tm.Name, v.Type().Field(i).Name)
			}
		}
	}
}

// A prefs file may name a theme this build does not have; that falls back to
// the default rather than to an empty palette.
func TestThemeNamed_FallsBackToDefault(t *testing.T) {
	if got := themeNamed("nope"); got.Name != themes[0].Name {
		t.Errorf("themeNamed(nope) = %q, want %q", got.Name, themes[0].Name)
	}
	if got := themeNamed("og"); got.Name != "og" {
		t.Errorf("themeNamed(og) = %q", got.Name)
	}
}
