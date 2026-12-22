package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
)

// MaxRSABits is the largest RSA key ssh-keygen makes; past it generation
// runs for hours with no way to cancel it.
const MaxRSABits = 16384

var (
	ErrDirNotFound      = errors.New("target directory not found")
	ErrReadDirFailed    = errors.New("failed to read key directory")
	ErrInvalidAlgorithm = errors.New("invalid algorithm")
	ErrMissingFilename  = errors.New("missing filename")
	ErrEmptyPassphrase  = errors.New("empty passphrase")
	ErrBitSizeTooSmall  = errors.New("bit size must be at least 2048")
	ErrBitSizeTooLarge  = fmt.Errorf("bit size must be at most %d", MaxRSABits)
	ErrKeyAlreadyExists = errors.New("key already exists")
	ErrWriteFailed      = errors.New("failed to write key file")
	ErrCreateFailed     = errors.New("failed to create key file")
	ErrEncodePrivateKey = errors.New("failed to encode private key")
)

// Algorithm is the SSH key algorithm used for generation.
type Algorithm string

const (
	AlgorithmEd25519 Algorithm = "ssh-ed25519"
	AlgorithmRSA     Algorithm = "ssh-rsa"
)

// GenerateOptions configures SSH key generation.
type GenerateOptions struct {
	Algorithm Algorithm
	Filename  string
	Overwrite bool
	BitSize   int
	Comment   string
	// Passphrase is the private-key passphrase as raw bytes so it can be zeroed.
	// GenerateKeys zeroes it (and any derived copy) before returning; callers
	// must treat it as consumed.
	Passphrase           []byte
	AllowEmptyPassphrase bool
}

// IsValid reports whether a is a supported generation algorithm.
func (a Algorithm) IsValid() bool {
	switch a {
	case AlgorithmEd25519, AlgorithmRSA:
		return true
	default:
		return false
	}
}

// GenerateKeys creates a new SSH key pair in dir according to opts.
// Ed25519 ignores BitSize; RSA defaults to 4096 when BitSize is 0.
// The passphrase in opts is zeroed before returning.
func GenerateKeys(dir string, opts GenerateOptions) (Key, error) {

	// Zero the passphrase (and thus the caller's shared backing array) once
	// we're done marshaling, limiting its lifetime in memory.
	defer crypto.ZeroBytes(opts.Passphrase)

	info, errDir := os.Stat(dir)
	if errDir != nil {
		if errors.Is(errDir, os.ErrNotExist) {
			return Key{}, fmt.Errorf("%w: %s", ErrDirNotFound, dir)
		}
		return Key{}, errDir
	}
	if !info.IsDir() {
		return Key{}, fmt.Errorf("%w: %s is not a directory", ErrDirNotFound, dir)
	}

	if !opts.Algorithm.IsValid() {
		return Key{}, fmt.Errorf("%w: %s", ErrInvalidAlgorithm, opts.Algorithm)
	}

	if opts.Filename == "" {
		return Key{}, ErrMissingFilename
	}

	if len(opts.Passphrase) == 0 {
		if !opts.AllowEmptyPassphrase {
			return Key{}, ErrEmptyPassphrase
		}
	}

	privatePath := filepath.Join(dir, opts.Filename)
	publicPath := privatePath + ".pub"

	// Lstat (not Stat) so a symlink at the target counts as "exists" and is
	// rejected rather than followed.
	_, errPriv := os.Lstat(privatePath)
	_, errPub := os.Lstat(publicPath)

	if !errors.Is(errPriv, os.ErrNotExist) || !errors.Is(errPub, os.ErrNotExist) {
		if !opts.Overwrite {
			return Key{}, fmt.Errorf("%w: %s", ErrKeyAlreadyExists, opts.Filename)
		}
	}

	var (
		signer  any
		public  any
		bitSize int
	)
	switch opts.Algorithm {
	case AlgorithmEd25519:
		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return Key{}, err
		}
		signer, public, bitSize = edPriv, edPub, 256

	case AlgorithmRSA:
		if opts.BitSize == 0 {
			opts.BitSize = 4096
		}
		if opts.BitSize < 2048 {
			return Key{}, fmt.Errorf("%w, your input: %d", ErrBitSizeTooSmall, opts.BitSize)
		}
		if opts.BitSize > MaxRSABits {
			return Key{}, fmt.Errorf("%w, your input: %d", ErrBitSizeTooLarge, opts.BitSize)
		}
		rsaPriv, err := rsa.GenerateKey(rand.Reader, opts.BitSize)
		if err != nil {
			return Key{}, err
		}
		signer, public, bitSize = rsaPriv, &rsaPriv.PublicKey, opts.BitSize
	}

	var privBlock *pem.Block
	var err error
	if len(opts.Passphrase) != 0 {
		privBlock, err = ssh.MarshalPrivateKeyWithPassphrase(signer, opts.Comment, opts.Passphrase)
	} else {
		privBlock, err = ssh.MarshalPrivateKey(signer, opts.Comment)
	}
	if err != nil {
		return Key{}, fmt.Errorf("%w: %w", ErrEncodePrivateKey, err)
	}
	privPem := pem.EncodeToMemory(privBlock)
	defer crypto.ZeroBytes(privPem)

	sshPub, err := ssh.NewPublicKey(public)
	if err != nil {
		return Key{}, err
	}
	pubPem := ssh.MarshalAuthorizedKey(sshPub)
	if opts.Comment != "" {
		pubPem = []byte(strings.TrimSpace(string(pubPem)) + " " + opts.Comment + "\n")
	}

	if err := writeKeyPair(privatePath, privPem, publicPath, pubPem, opts.Overwrite); err != nil {
		if errors.Is(err, os.ErrExist) {
			return Key{}, fmt.Errorf("%w: %s", ErrKeyAlreadyExists, opts.Filename)
		}
		return Key{}, fmt.Errorf("%w: %w", ErrWriteFailed, err)
	}

	return Key{
		PrivateKeyPath: privatePath,
		PublicKeyPath:  publicPath,
		HasPassphrase:  len(opts.Passphrase) != 0,
		PrivatePerm:    0600,
		PublicPerm:     0644,
		Algorithm:      string(opts.Algorithm),
		ModifiedAt:     time.Now(),
		Fingerprint:    ssh.FingerprintSHA256(sshPub),
		BitSize:        bitSize,
		Comment:        opts.Comment,
	}, nil
}
