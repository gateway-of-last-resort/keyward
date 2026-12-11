package keys

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Key represents a parsed SSH key pair (or public-only key) found on disk.
//
// PrivateKeyPath and UnparsedPrivatePath are mutually exclusive: when a private
// file exists, exactly one of them is set, and both are empty for a public-only
// key. So PrivateKeyPath is empty unless there is a usable private key, and code
// that needs the file regardless of whether it parsed should use PrivateFilePath.
type Key struct {
	PrivateKeyPath string
	// UnparsedPrivatePath is a private file that exists but could not be read or
	// recognised as PEM (junk or a BOM ahead of -----BEGIN, bad permissions).
	UnparsedPrivatePath string
	PublicKeyPath       string
	HasPassphrase       bool
	IsPublicOnly        bool
	PrivatePerm         os.FileMode
	PublicPerm          os.FileMode
	Algorithm           string
	ModifiedAt          time.Time
	Fingerprint         string
	BitSize             int
	Comment             string
}

// PrivateFilePath returns the private file backing this key whether or not it
// parsed, or "" for a public-only key.
func (k Key) PrivateFilePath() string {
	if k.PrivateKeyPath != "" {
		return k.PrivateKeyPath
	}
	return k.UnparsedPrivatePath
}

// defaultIdentityNames are the files ssh offers when no IdentityFile applies.
var defaultIdentityNames = map[string]bool{
	"id_rsa": true, "id_ecdsa": true, "id_ecdsa_sk": true,
	"id_ed25519": true, "id_ed25519_sk": true,
}

// IsDefaultIdentity reports whether ssh offers the key at path to a host
// that names no IdentityFile.
func IsDefaultIdentity(path string) bool {
	return defaultIdentityNames[filepath.Base(path)]
}

// IdentityPath returns the path that identifies this key: its private file,
// falling back to the public one. Audit findings and the UI both key off this, so
// they must resolve a key the same way.
func (k Key) IdentityPath() string {
	if p := k.PrivateFilePath(); p != "" {
		return p
	}
	return k.PublicKeyPath
}

// isLeftover reports whether name is a working file an interrupted write,
// rotation or restore can leave behind. Such a file may hold key material, but
// it is not a key the user has.
func isLeftover(name string) bool {
	base := strings.TrimSuffix(name, ".pub")
	return strings.HasPrefix(name, ".tmp-") ||
		strings.HasSuffix(base, ".rotate-tmp") ||
		strings.HasSuffix(base, ".pre-restore")
}

// unparsedKeyFile reports whether a private file that cannot be read as a key
// and has no .pub is still listed: it is named like an ssh-keygen key or opens
// with a PEM private key header. Other files in the SSH dir are not keys.
func unparsedKeyFile(path string, data []byte) bool {
	if path == "" {
		return false
	}
	if strings.HasPrefix(filepath.Base(path), "id_") {
		return true
	}
	firstLine, _, _ := bytes.Cut(data, []byte("\n"))
	return bytes.HasPrefix(firstLine, []byte("-----BEGIN")) && bytes.Contains(firstLine, []byte("PRIVATE KEY"))
}

type keyPairs struct {
	privatePath string
	publicPath  string
}

// Parse scans path for SSH key pairs and returns all recognised keys sorted by IdentityPath.
func Parse(path string) ([]Key, error) {

	entries, err := os.ReadDir(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Wrap the original error so errors.Is(err, fs.ErrNotExist) also
			// holds for callers; the message still carries the path.
			return nil, fmt.Errorf("%w: %w", ErrDirNotFound, err)
		}
		return nil, fmt.Errorf("%w: %w", ErrReadDirFailed, err)
	}

	pairs := make(map[string]*keyPairs)

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		filename := entry.Name()

		if strings.HasSuffix(filename, ".bak") || isLeftover(filename) {
			continue
		}

		baseName := strings.TrimSuffix(filename, ".pub")

		if pairs[baseName] == nil {
			pairs[baseName] = &keyPairs{}
		}

		fullPath := filepath.Join(path, filename)

		if strings.HasSuffix(filename, ".pub") {
			pairs[baseName].publicPath = fullPath
		} else {
			pairs[baseName].privatePath = fullPath
		}
	}

	var listOfKeys []Key
	privateFileHeader := []byte("-----BEGIN")

	for _, pair := range pairs {
		var temp Key
		isValid := false
		var parsedPublicKey ssh.PublicKey
		var privateData []byte

		if pair.privatePath != "" {
			var err error
			privateData, err = os.ReadFile(pair.privatePath)
			if err == nil && bytes.HasPrefix(privateData, privateFileHeader) {
				temp.PrivateKeyPath = pair.privatePath

				if stat, err := os.Stat(pair.privatePath); err == nil {
					temp.PrivatePerm = stat.Mode().Perm()
					temp.ModifiedAt = stat.ModTime()
				}

				rawKey, err := ssh.ParseRawPrivateKey(privateData)

				var passphraseErr *ssh.PassphraseMissingError
				if errors.As(err, &passphraseErr) {
					isValid = true
					temp.HasPassphrase = true
				} else if err == nil {
					isValid = true
					switch pk := rawKey.(type) {
					case *rsa.PrivateKey:
						temp.BitSize = pk.N.BitLen()

					case *ecdsa.PrivateKey:
						temp.BitSize = pk.Curve.Params().BitSize

					case ed25519.PrivateKey, *ed25519.PrivateKey:
						temp.BitSize = 256

					case *dsa.PrivateKey:
						temp.BitSize = pk.P.BitLen()
					}

					signer, err := ssh.NewSignerFromKey(rawKey)
					if err == nil {
						parsedPublicKey = signer.PublicKey()
					}
				}
			} else {
				// The file is there but unusable. Record it so delete can remove it
				// and the audit can name it; leave PrivatePerm and ModifiedAt zero so
				// the permission and age checks keep skipping it.
				temp.UnparsedPrivatePath = pair.privatePath
			}
		} else {
			temp.IsPublicOnly = true
		}

		if pair.publicPath != "" {
			publicData, err := os.ReadFile(pair.publicPath)
			if err == nil {
				pubKey, comment, _, _, err := ssh.ParseAuthorizedKey(publicData)
				if err == nil {
					temp.PublicKeyPath = pair.publicPath
					temp.Comment = comment
					isValid = true

					if stat, err := os.Stat(pair.publicPath); err == nil {
						temp.PublicPerm = stat.Mode().Perm()
					}

					if parsedPublicKey == nil {
						parsedPublicKey = pubKey
					}
				}
			}

		}

		if !isValid && pair.publicPath == "" && unparsedKeyFile(pair.privatePath, privateData) {
			temp = Key{UnparsedPrivatePath: pair.privatePath}
			isValid = true
		}
		if !isValid {
			continue
		}

		if parsedPublicKey != nil {
			temp.Algorithm = parsedPublicKey.Type()
			temp.Fingerprint = ssh.FingerprintSHA256(parsedPublicKey)
			// For passphrase-protected keys, BitSize was not set from the private key.
			// Extract it from the public key instead.
			if temp.BitSize == 0 {
				if cp, ok := parsedPublicKey.(ssh.CryptoPublicKey); ok {
					switch pub := cp.CryptoPublicKey().(type) {
					case *rsa.PublicKey:
						temp.BitSize = pub.N.BitLen()
					case *ecdsa.PublicKey:
						temp.BitSize = pub.Curve.Params().BitSize
					case ed25519.PublicKey:
						temp.BitSize = 256
					}
				}
			}
		}
		listOfKeys = append(listOfKeys, temp)

	}

	// Sort on IdentityPath, not PrivateKeyPath: the latter is empty for public-only
	// and unparsed keys, so they all compared equal and their order varied between
	// runs with the map iteration order.
	sort.Slice(listOfKeys, func(i, j int) bool {
		return listOfKeys[i].IdentityPath() < listOfKeys[j].IdentityPath()
	})

	return listOfKeys, nil
}
