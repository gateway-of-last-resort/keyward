// Package knownhosts parses and edits an OpenSSH known_hosts file.
//
// It is deliberately read-mostly: Parse turns the file into a list of Entry
// values for display, and Forget removes a single entry by its 1-based line
// number, rewriting the file atomically while preserving the original mode and
// leaving every other line byte-for-byte unchanged.
package knownhosts

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
)

var (
	// ErrFileNotFound is returned by Forget when path does not exist. Parse
	// treats a missing file as an empty list instead (like keys.Parse).
	ErrFileNotFound = errors.New("known_hosts file not found")
	// ErrLineOutOfRange is returned by Forget when lineNum does not name a line.
	ErrLineOutOfRange = errors.New("line number out of range")
	// ErrReadFailed wraps an underlying read error.
	ErrReadFailed = errors.New("failed to read known_hosts file")
	// ErrWriteFailed wraps an underlying write error.
	ErrWriteFailed = errors.New("failed to write known_hosts file")
	// ErrEntryChanged is returned by Forget when the line no longer holds the
	// entry the caller parsed, because the file was rewritten in between.
	ErrEntryChanged = errors.New("known_hosts changed since it was read")
)

// Entry is one parsed known_hosts line.
type Entry struct {
	Hosts       []string // host patterns this entry matches (raw; hashed hosts stay as |1|salt|hash)
	Hashed      bool     // true when the host field is a hashed |1|… token
	Marker      string   // "", "cert-authority", or "revoked"
	KeyType     string   // e.g. "ssh-ed25519", "ecdsa-sha2-nistp256"
	Fingerprint string   // SHA256 fingerprint of the public key
	Comment     string   // trailing comment, if any
	LineNum     int      // 1-based line number in the file (for Forget)
	Raw         string   // the original line, verbatim
}

// Parse reads path and returns one Entry per recognised known_hosts line.
//
// Blank lines, comment lines, and lines that fail to parse are skipped. A
// missing file yields an empty slice and a nil error.
func Parse(path string) ([]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: %w", ErrReadFailed, err)
	}

	var entries []Entry
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		marker, hosts, pubKey, comment, _, perr := ssh.ParseKnownHosts([]byte(line))
		if perr != nil {
			// Malformed or unsupported line — leave it in the file but don't list it.
			continue
		}

		hashed := len(hosts) > 0 && strings.HasPrefix(hosts[0], "|1|")
		entries = append(entries, Entry{
			Hosts:       hosts,
			Hashed:      hashed,
			Marker:      marker,
			KeyType:     pubKey.Type(),
			Fingerprint: ssh.FingerprintSHA256(pubKey),
			Comment:     comment,
			LineNum:     i + 1,
			Raw:         line,
		})
	}
	return entries, nil
}

// Forget removes the line numbered lineNum (1-based) from path and rewrites the
// file atomically, preserving its mode. Every other line is kept byte-for-byte,
// including the file's trailing-newline shape. raw is the line as Parse returned
// it (Entry.Raw); if the line now differs, nothing is removed and
// ErrEntryChanged is returned.
func Forget(path string, lineNum int, raw string) error {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrFileNotFound, path)
		}
		return fmt.Errorf("%w: %w", ErrReadFailed, err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReadFailed, err)
	}

	lines := strings.Split(string(data), "\n")
	if lineNum < 1 || lineNum > len(lines) {
		return fmt.Errorf("%w: %d", ErrLineOutOfRange, lineNum)
	}
	if lines[lineNum-1] != raw {
		return fmt.Errorf("%w: line %d", ErrEntryChanged, lineNum)
	}

	kept := make([]string, 0, len(lines)-1)
	kept = append(kept, lines[:lineNum-1]...)
	kept = append(kept, lines[lineNum:]...)

	if err := fsutil.WriteAtomic(path, []byte(strings.Join(kept, "\n")), info.Mode().Perm()); err != nil {
		return fmt.Errorf("%w: %w", ErrWriteFailed, err)
	}
	return nil
}
