package ui

import (
	"strings"
	"testing"
)

// The bit size field exists only for RSA, so for Ed25519 the focus steps over it
// in both directions.
func TestGenerate_FocusSkipsBitSizeForEd25519(t *testing.T) {
	m := newGenerateModel(t.TempDir())
	for m.focused != inComment+1 {
		m = m.moveFocus(1)
	}
	if m = m.moveFocus(1); m.focused != inPass+1 {
		t.Fatalf("down from Comment: focus = %d, want Passphrase (%d)", m.focused, inPass+1)
	}
	if m = m.moveFocus(-1); m.focused != inComment+1 {
		t.Fatalf("up from Passphrase: focus = %d, want Comment (%d)", m.focused, inComment+1)
	}

	rsa := newGenerateModel(t.TempDir()).toggleCurrent("right")
	for rsa.focused != inComment+1 {
		rsa = rsa.moveFocus(1)
	}
	if rsa = rsa.moveFocus(1); rsa.focused != inBits+1 {
		t.Fatalf("RSA, down from Comment: focus = %d, want Bit size (%d)", rsa.focused, inBits+1)
	}
}

func TestGenerate_RSABitSizeMustBeANumber(t *testing.T) {
	m := newGenerateModel(t.TempDir()).toggleCurrent("right")
	m = genType(m, inFilename+1, "id_rsa")
	m = genType(m, inBits+1, "big")
	m = genType(m, inPass+1, "secret")
	m = genType(m, inPassConf+1, "secret")
	got, cmd := m.submit()
	if cmd != nil || got.formErr == nil || !strings.Contains(got.formErr.Error(), "must be a number") {
		t.Fatalf("formErr = %v, cmd nil = %v", got.formErr, cmd == nil)
	}
}
