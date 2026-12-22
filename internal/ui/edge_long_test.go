package ui

// Very long and very short paths.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

// edgeDeep is a relative path longer than n characters, spaces in it.
func edgeDeep(n int) string {
	var sb strings.Builder
	for sb.Len() < n {
		sb.WriteString("a directory with spaces/")
	}
	return strings.TrimSuffix(sb.String(), "/")
}

func TestEdge_LongSSHDirFits(t *testing.T) {
	w := edgeNewWorld(t, edgeDeep(260))
	w.key(t, "id_ed25519", "me")
	w.key(t, "work_key", "work")
	w.write(t, ".tmp-48121", "half\n")
	w.write(t, "config", "Host github.com\n    IdentityFile \""+w.sshDir+"/id_ed25519\"\n\nHost prod\n    Port 70000\n")
	w.write(t, "known_hosts", "h.example "+edgeHostKey+"\n")
	if err := writeDummyBackups(w.vaultDir+"/backups", "2026-01-02_00-00-00.tar.age"); err != nil {
		t.Fatal(err)
	}
	// These filters match nothing in this world.
	noRow := map[string]bool{"keys filter typing": true, "keys filter no match": true, "config filter": true,
		"audit filter": true, "audit leftover question": true}
	found := edgeFound{}
	for _, size := range [][2]int{{80, 24}, {140, 40}} {
		for _, mode := range edgeModes() {
			m := mode.do(t, w.open(t, size[0], size[1], nil))
			for _, bad := range edgeFrame(m, size[0], size[1]) {
				found.add(mode.name+" / "+edgeKind(bad), fmt.Sprintf("%dx%d %s", size[0], size[1], bad))
			}
			if mode.cursor && !noRow[mode.name] && !edgeFocusShows(m) {
				found.add(mode.name+" / no cursor", fmt.Sprintf("%dx%d", size[0], size[1]))
			}
		}
	}
	found.report(t)
}

func TestEdge_OneCharacterSSHDir(t *testing.T) {
	var ks []keys.Key
	for _, n := range []string{"id_ed25519", "id_rsa"} {
		ks = append(ks, keys.Key{
			PrivateKeyPath: "/" + n, PublicKeyPath: "/" + n + ".pub", Algorithm: "ssh-ed25519",
			Fingerprint: "SHA256:" + strings.Repeat("A", 43), BitSize: 256,
		})
	}
	w := edgeNewWorld(t, "")
	for _, size := range [][2]int{{80, 24}, {140, 40}} {
		m := New(ks, nil, edgeReport(), "/", w.vaultDir)
		m.store = &storage.Store{Keys: map[string]storage.KeyMetadata{}}
		m = edgeResize(m, size[0], size[1])
		m.active = ScreenKeys
		m = m.refreshAll()
		edgeAssertFrame(t, m, size[0], size[1], "keys")
		if !strings.Contains(edgeText(m), "id_rsa") {
			t.Errorf("%dx%d: a key in / is not listed by name", size[0], size[1])
		}
		for _, mode := range []edgeMode{
			{name: "detail", do: edgeOn(ScreenKeys, "enter")},
			{name: "rotate", do: edgeOn(ScreenKeys, "enter", "r")},
			{name: "generate", do: edgeOn(ScreenKeys, "a")},
			{name: "delete", do: edgeOn(ScreenKeys, "d")},
			{name: "settings", do: edgeOn(ScreenSettings)},
			{name: "known hosts", do: edgeOn(ScreenKnownHosts)},
		} {
			edgeAssertFrame(t, mode.do(t, m), size[0], size[1], mode.name)
		}
	}
}

// A form over one key says which key, however long the SSH directory is.
func TestEdge_FormTitlesAtEveryPathLength(t *testing.T) {
	w := edgeStandard(t)
	for _, mode := range []edgeMode{
		{name: "rotate", do: edgeOn(ScreenKeys, "enter", "r")},
		{name: "metadata", do: edgeOn(ScreenKeys, "enter", "e")},
		{name: "agent", do: edgeAgentForm},
	} {
		for l := 12; l <= 300; l += 9 {
			m := edgePathsIn(w.open(t, 80, 24, nil), "/home/me/"+strings.Repeat("d", l-9))
			name := detailName(m.keys[0])
			m = mode.do(t, m)
			edgeAssertFrame(t, m, 80, 24, mode.name)
			if !strings.Contains(edgeText(m), name) {
				t.Errorf("%s: %q is cut at SSH dir length %d:\n%s", mode.name, name, l, edgePlain(m)[3])
				break
			}
		}
	}
}
