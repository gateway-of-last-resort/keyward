package ui

// Long values and notes come back whole from the editors.

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

func TestEdge_LongValuesEditedInPlace(t *testing.T) {
	for _, n := range []int{5000, 100000} {
		long := "ssh " + strings.Repeat("x", n) + " end"
		w := edgeNewWorld(t, "")
		w.write(t, "config", "Host a\n    ProxyCommand "+long+"\n")
		m := edgeKeys(t, edgeGo(w.open(t, 80, 24, nil), ScreenConfig), "enter", "e")
		start := time.Now()
		m = edgeType(t, m, "Z")
		m = edgeKeys(t, m, "home", "left", "right", "end")
		per := time.Since(start) / 5
		edgeAssertFrame(t, m, 80, 24, "editing")
		if !strings.Contains(edgeText(m), "endZ") {
			t.Errorf("%d: the end of the value is not shown with the cursor on it", n)
		}
		m = edgeKeys(t, m, "enter")
		edgeAssertFrame(t, m, 80, 24, "edited")
		if got := m.cfg.Blocks[0].Tokens[1].Value; got != long+"Z" {
			t.Errorf("%d: the value is %d bytes, want %d", n, len(got), len(long)+1)
		}
		if !edgeRace && runtime.GOOS != "windows" && n <= 5000 && per > 100*time.Millisecond {
			t.Errorf("%d characters: %v per key", n, per)
		}

		m = edgeKeys(t, m, "a")
		m = edgeKeys(t, edgeType(t, m, "RemoteCommand"), "enter")
		next, _ := m.Update(edgePaste(long))
		m = next.(Model)
		edgeAssertFrame(t, m, 80, 24, "add form")
		m = edgeKeys(t, m, "enter", "enter")
		if out := string(config.Serialize(m.cfg)); !strings.Contains(out, "RemoteCommand "+long+"\n") {
			t.Errorf("%d: the added value was cut, the file is %d bytes", n, len(out))
		}
	}
}

// edgeNote opens the metadata form of the only key of a world whose note is note.
func edgeNote(t *testing.T, note string) (Model, string) {
	t.Helper()
	w := edgeNewWorld(t, "")
	w.key(t, "id_ed25519", "me")
	fp := w.open(t, 80, 24, nil).keys[0].Fingerprint
	m := w.open(t, 80, 24, map[string]storage.KeyMetadata{fp: {Fingerprint: fp, Note: note}})
	return edgeKeys(t, m, "enter", "e"), fp
}

func edgeLines(n int) string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = "note line " + strings.Repeat("i", i%7+1)
	}
	return strings.Join(lines, "\n")
}

func TestEdge_LongNoteSurvivesSaving(t *testing.T) {
	note := edgeLines(100) + "\n\n中文 🔑 " + strings.Repeat("w", 900)
	m, fp := edgeNote(t, note)
	edgeAssertFrame(t, m, 80, 24, "metadata form")
	m = edgePress(t, m, "tab", "tab", "enter")
	if got := m.store.Keys[fp].Note; got != note {
		t.Errorf("a %d byte note came back as %d bytes", len(note), len(got))
	}
}

// Eight lines is where bubbles' textarea stops by default.
func TestEdge_NoteTakesANinthLine(t *testing.T) {
	m, fp := edgeNote(t, edgeLines(8))
	m = edgeType(t, edgeKeys(t, m, "tab", "enter"), "ninth")
	m = edgePress(t, m, "tab", "enter")
	if got := strings.Count(m.store.Keys[fp].Note, "\n") + 1; got != 9 {
		t.Errorf("the note has %d lines, want 9: %q", got, m.store.Keys[fp].Note)
	}
}
