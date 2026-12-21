package agent_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	xagent "golang.org/x/crypto/ssh/agent"

	kagent "github.com/gateway-of-last-resort/keyward/internal/agent"
)

// newKeyPEM returns an unencrypted ed25519 private key in PEM form and its
// expected SHA256 fingerprint.
func newKeyPEM(t *testing.T) ([]byte, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test@agent")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block), ssh.FingerprintSHA256(signer.PublicKey())
}

func TestAddAndLoaded(t *testing.T) {
	keyring := xagent.NewKeyring()
	pemBytes, wantFP := newKeyPEM(t)

	if err := kagent.AddKey(keyring, pemBytes, nil, "test@agent"); err != nil {
		t.Fatalf("AddKey: %v", err)
	}

	loaded, err := kagent.Loaded(keyring)
	if err != nil {
		t.Fatalf("Loaded: %v", err)
	}
	if !loaded[wantFP] {
		t.Fatalf("fingerprint %s not reported as loaded; got %v", wantFP, loaded)
	}
}

func TestAddKey_PassphraseRequired(t *testing.T) {
	keyring := xagent.NewKeyring()

	// Marshal an ed25519 key with a passphrase so ParseRawPrivateKey reports
	// it as missing when none is supplied.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "c", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(block)

	if err := kagent.AddKey(keyring, pemBytes, nil, "c"); !errors.Is(err, kagent.ErrPassphraseRequired) {
		t.Fatalf("err = %v, want ErrPassphraseRequired", err)
	}
	if err := kagent.AddKey(keyring, pemBytes, []byte("secret"), "c"); err != nil {
		t.Fatalf("AddKey with correct passphrase: %v", err)
	}
}

func TestLoadedFingerprints_NoAgent(t *testing.T) {
	for _, tc := range []struct{ name, sock string }{
		{"SSH_AUTH_SOCK is not set", ""},
		{"nothing listens", filepath.Join(t.TempDir(), "agent.sock")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSH_AUTH_SOCK", tc.sock)
			_, err := kagent.LoadedFingerprints()
			if !errors.Is(err, kagent.ErrNoAgent) {
				t.Fatalf("err = %v, want ErrNoAgent", err)
			}
			if notSet := strings.Contains(err.Error(), "not set"); notSet != (tc.sock == "") {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestAddKey_WrongPassphrase(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "enc", []byte("right"))
	if err != nil {
		t.Fatal(err)
	}
	err = kagent.AddKey(xagent.NewKeyring(), pem.EncodeToMemory(block), []byte("wrong"), "enc")
	if !errors.Is(err, kagent.ErrWrongPassphrase) || err.Error() != "wrong passphrase" {
		t.Fatalf("err = %v, want exactly %q", err, kagent.ErrWrongPassphrase)
	}
}

// A .pub or a file that is no key at all used to fail with ssh's bare
// "no key found".
func TestAddKey_NotAPrivateKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		data []byte
		want string
	}{
		{"public key", ssh.MarshalAuthorizedKey(sshPub), "this is a public key"},
		{"junk", []byte("garbage\n"), "not a recognized private key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := kagent.AddKey(xagent.NewKeyring(), tt.data, nil, "c")
			if !errors.Is(err, kagent.ErrNotPrivateKey) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want ErrNotPrivateKey mentioning %q", err, tt.want)
			}
		})
	}
}
