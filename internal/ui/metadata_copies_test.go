package ui

import (
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

// Metadata is stored per fingerprint, so two files holding one key share it.
// Deleting or rotating one copy used to erase the tags and note of the other.
func TestMetadataSurvivesWhileACopyRemains(t *testing.T) {
	const fp = "SHA256:shared"
	copies := func() []keys.Key {
		return []keys.Key{
			{PrivateKeyPath: "/ssh/id_a", PublicKeyPath: "/ssh/id_a.pub", Algorithm: "ssh-ed25519", Fingerprint: fp},
			{PrivateKeyPath: "/ssh/id_b", PublicKeyPath: "/ssh/id_b.pub", Algorithm: "ssh-ed25519", Fingerprint: fp},
		}
	}
	model := func() Model {
		store := storage.Store{Keys: map[string]storage.KeyMetadata{
			fp: {Fingerprint: fp, Tags: []string{"work"}, Note: "laptop", LinkedHosts: []string{}},
		}}
		return Model{keys: copies(), store: &store, saver: &app.MetaSaver{}, sshDir: "/ssh"}
	}
	has := func(m Model, fingerprint string) bool {
		_, err := storage.Get(*m.store, fingerprint)
		return err == nil
	}

	t.Run("delete one copy, then the other", func(t *testing.T) {
		m := model()
		next, _ := m.Update(keyDeletedMsg{path: "/ssh/id_a"})
		m = next.(Model)
		if !has(m, fp) {
			t.Fatal("deleting one copy erased the metadata the other copy still uses")
		}
		next, _ = m.Update(keyDeletedMsg{path: "/ssh/id_b"})
		m = next.(Model)
		if has(m, fp) {
			t.Error("deleting the last copy should drop its metadata")
		}
	})

	t.Run("rotate one copy", func(t *testing.T) {
		m := model()
		newKey := keys.Key{PrivateKeyPath: "/ssh/id_a", PublicKeyPath: "/ssh/id_a.pub", Algorithm: "ssh-ed25519", Fingerprint: "SHA256:new"}
		next, _ := m.Update(keyRotatedMsg{
			oldPath: "/ssh/id_a", bakPath: "/ssh/id_a.bak", oldFingerprint: fp, oldTags: []string{"work"}, oldNote: "laptop", newKey: newKey,
		})
		m = next.(Model)
		// The old private key stays on disk, which matters when it was rotated
		// because it leaked.
		if !strings.Contains(m.status.text, "id_a.bak") {
			t.Errorf("rotation message should name the kept old key: %q", m.status.text)
		}
		if !has(m, fp) {
			t.Error("rotating one copy erased the metadata of the copy left behind")
		}
		if got, err := storage.Get(*m.store, "SHA256:new"); err != nil || got.Note != "laptop" {
			t.Errorf("the rotated key should carry the note over: %+v, %v", got, err)
		}
	})
}

// A new key takes its place in name order, as after a rescan, and a forced
// import over a listed file replaces its row instead of adding a second one.
func TestWithKey(t *testing.T) {
	ks := []keys.Key{{PrivateKeyPath: "/s/a"}, {PrivateKeyPath: "/s/c"}}
	got := withKey(ks, keys.Key{PrivateKeyPath: "/s/b"})
	if len(got) != 3 || got[1].PrivateKeyPath != "/s/b" {
		t.Errorf("insert: %v", got)
	}
	got = withKey(got, keys.Key{PrivateKeyPath: "/s/c", Fingerprint: "new"})
	if len(got) != 3 || got[2].Fingerprint != "new" {
		t.Errorf("replace: %v", got)
	}
	if len(ks) != 2 || ks[1].Fingerprint != "" {
		t.Errorf("the input slice was changed: %v", ks)
	}
}
