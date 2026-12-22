package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	kagent "github.com/gateway-of-last-resort/keyward/internal/agent"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

// GenerateKey creates a key pair in dir. A failure the form can point at (the
// file exists, the directory is missing, the RSA size is out of range) comes
// back as a FieldError.
func GenerateKey(dir string, opts keys.GenerateOptions) (keys.Key, error) {
	k, err := keys.GenerateKeys(dir, opts)
	switch {
	case errors.Is(err, keys.ErrKeyAlreadyExists), errors.Is(err, keys.ErrMissingFilename):
		return k, onField(FieldFilename, err)
	case errors.Is(err, keys.ErrDirNotFound):
		return k, onField(FieldDirectory, err)
	case errors.Is(err, keys.ErrBitSizeTooSmall), errors.Is(err, keys.ErrBitSizeTooLarge):
		return k, onField(FieldBits, err)
	}
	return k, err
}

// ImportKey copies the private key at path (and its public half) into sshDir.
// A path that is missing, not a key or already taken is blamed on the path.
func ImportKey(sshDir, path string, overwrite bool) (keys.Key, error) {
	k, err := keys.ImportKey(sshDir, path, keys.ImportOptions{Overwrite: overwrite})
	switch {
	case errors.Is(err, keys.ErrSourceNotFound), errors.Is(err, keys.ErrInvalidKey),
		errors.Is(err, keys.ErrKeyAlreadyExists):
		return k, onField(FieldPath, err)
	}
	return k, err
}

// Rotation is a finished key rotation.
type Rotation struct {
	Old keys.Key
	New keys.Key
	// Backup is where the old private key is kept ("" when it was not kept).
	Backup string
}

// RotateRSAMinBits is the RSA size a rotation clamps up to, so a key the audit
// flags as too small rotates into a strong one instead of failing on the same
// size GenerateKeys rejects.
const RotateRSAMinBits = 4096

// RotateBitSize picks the RSA size for a rotation: a weak size is raised to
// RotateRSAMinBits, a strong one is kept. Other algorithms ignore the size.
func RotateBitSize(algorithm string, oldBits int) int {
	if keys.Algorithm(algorithm) == keys.AlgorithmRSA && oldBits < RotateRSAMinBits {
		return RotateRSAMinBits
	}
	return oldBits
}

// CanRotate reports whether k can be rotated: rotation needs a usable private
// file and an algorithm GenerateKeys produces (Ed25519 or RSA).
func CanRotate(k keys.Key) bool {
	return k.PrivateKeyPath != "" && keys.Algorithm(k.Algorithm).IsValid()
}

// RotateKey replaces k with a new pair of the same algorithm and name. An
// empty passphrase leaves the new private key unencrypted.
func RotateKey(k keys.Key, comment, passphrase string) (Rotation, error) {
	opts := keys.GenerateOptions{
		Algorithm:            keys.Algorithm(k.Algorithm),
		Filename:             filepath.Base(k.PrivateKeyPath),
		Overwrite:            true,
		BitSize:              RotateBitSize(k.Algorithm, k.BitSize),
		Comment:              comment,
		Passphrase:           []byte(passphrase),
		AllowEmptyPassphrase: passphrase == "",
	}
	newKey, bak, err := keys.RotateKey(k, opts)
	if err != nil {
		return Rotation{}, err
	}
	return Rotation{Old: k, New: newKey, Backup: bak}, nil
}

// DeleteKey removes the key's files: the private file (an unrecognised one
// too), the public file and the .bak copies a rotation left.
func DeleteKey(k keys.Key) error {
	// Every path is checked for "" so a public-only key never turns "" + ".bak"
	// into a removal in the working directory.
	priv := k.PrivateFilePath()
	if priv != "" {
		// Stop before touching the .pub: it is what keeps the key visible to
		// keys.Parse, so a private file that could not be removed stays findable.
		if err := os.Remove(priv); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_ = os.Remove(priv + ".bak")
	}
	pub := k.PublicKeyPath
	if pub == "" && priv != "" {
		pub = priv + ".pub"
	}
	if pub != "" {
		_ = os.Remove(pub)
		_ = os.Remove(pub + ".bak")
	}
	return nil
}

// AddToAgent loads k into the ssh-agent, decrypting it with passphrase when it
// is encrypted; a wrong or missing passphrase is blamed on FieldPassphrase.
// The passphrase is zeroed before AddToAgent returns.
func AddToAgent(k keys.Key, passphrase []byte) error {
	defer crypto.ZeroBytes(passphrase)
	pem, err := os.ReadFile(k.PrivateKeyPath)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(pem)
	comment := k.Comment
	if comment == "" {
		comment = filepath.Base(k.PrivateKeyPath)
	}
	err = kagent.Add(pem, passphrase, comment)
	if errors.Is(err, kagent.ErrWrongPassphrase) || errors.Is(err, kagent.ErrPassphraseRequired) {
		return onField(FieldPassphrase, err)
	}
	return err
}

// PublicKeyLine is the first line of k's public file, without control
// characters: pasted into a terminal, an escape sequence in the comment would
// run there just as it would on screen.
func PublicKeyLine(k keys.Key) (string, error) {
	path := k.PublicKeyPath
	if path == "" {
		path = k.PrivateKeyPath + ".pub"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return PublicKeyText(data), nil
}

// PublicKeyText is PublicKeyLine for the contents of a public key file.
func PublicKeyText(data []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(data)), "\n")
	return strings.TrimSpace(StripControl(line))
}

// StripControl drops control characters (C0, DEL and C1) from text read off
// disk, turning a tab into a space so the words around it stay apart.
func StripControl(s string) string {
	isControl := func(r rune) bool { return r < 0x20 || (r >= 0x7f && r <= 0x9f) }
	if !strings.ContainsFunc(s, isControl) {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case isControl(r):
			return -1
		}
		return r
	}, s)
}
