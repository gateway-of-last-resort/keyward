package ui

import (
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/keys"
)

// Rotating with both passphrase fields empty writes an unencrypted key, which
// the audit then reports as Critical. The form says so once and proceeds only
// on a second Enter.
func TestRotate_EmptyPassphraseAsksOnce(t *testing.T) {
	key := keys.Key{
		PrivateKeyPath: "/ssh/id_x", PublicKeyPath: "/ssh/id_x.pub",
		Algorithm: "ssh-ed25519", Fingerprint: "SHA256:x", HasPassphrase: true,
	}
	open := func() keyDetailModel {
		m := newKeyDetailModel(key, nil, nil, false)
		m.width, m.height = 118, 30
		m, _ = m.update(k("r"))
		m, _ = m.update(k("enter")) // comment -> passphrase
		m, _ = m.update(k("enter")) // passphrase -> confirm
		return m
	}

	t.Run("second enter rotates", func(t *testing.T) {
		m := open()
		m, cmd := m.update(k("enter"))
		if cmd != nil || !m.confirmRotate {
			t.Fatal("the first Enter with no passphrase must only warn")
		}
		if !strings.Contains(m.rotFormErr, "unencrypted") {
			t.Fatalf("warning = %q", m.rotFormErr)
		}
		m, cmd = m.update(k("enter"))
		if cmd == nil || m.confirmRotate {
			t.Fatal("the second Enter should start the rotation")
		}
	})

	t.Run("typing withdraws the warning", func(t *testing.T) {
		m := open()
		m, _ = m.update(k("enter"))
		m, _ = m.update(k("x"))
		if m.rotFormErr != "" || m.rotEmptyAsked {
			t.Fatalf("warning should clear on input: err=%q asked=%v", m.rotFormErr, m.rotEmptyAsked)
		}
	})

	t.Run("a passphrase needs no confirmation", func(t *testing.T) {
		m := newKeyDetailModel(key, nil, nil, false)
		m, _ = m.update(k("r"))
		m, _ = m.update(k("enter"))
		m, _ = m.update(k("secret"))
		m, _ = m.update(k("enter"))
		m, _ = m.update(k("secret"))
		if _, cmd := m.update(k("enter")); cmd == nil {
			t.Fatal("matching passphrases should rotate at once")
		}
	})
}
