package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/pkg/crypto"
	"golang.org/x/crypto/ssh"
)

const maxKeyAge = 12 * 30 * 24 * time.Hour

// posixPermsEnforceable reports whether POSIX permission bits (0600 / 0700 /
// 0o077) are meaningful on this platform. On Windows os.FileMode is synthesized
// from file attributes and never matches these patterns, so real access is
// governed by NTFS ACLs instead. When this returns false the mode-equality
// checks are skipped and checkPlatformPermissionModel emits one Info describing
// the model, rather than each check silently skipping or raising a false alarm.
func posixPermsEnforceable() bool { return runtime.GOOS != "windows" }

// checkPlatformPermissionModel emits a single Info on platforms where Keyward
// cannot verify POSIX permission bits (Windows), so the audit still tells the
// user how their SSH files are actually protected instead of quietly skipping
// the permission checks. It returns nothing where the bits are enforceable.
func checkPlatformPermissionModel() []AuditResult {
	if posixPermsEnforceable() {
		return nil
	}
	return []AuditResult{{
		Severity: Info,
		Category: CategorySystem,
		Message:  "File access on Windows is governed by NTFS ACLs, not POSIX permission bits; the 0600/0700 checks are skipped",
		Fix:      "Verify ~/.ssh and your private keys are restricted to your user account (Properties -> Security)",
	}}
}

func checkPassphrase(key keys.Key) []AuditResult {

	var results []AuditResult

	// A public-only key legitimately has no private half; nothing to check.
	if key.IsPublicOnly {
		return results
	}

	// Not public-only, yet keys.Parse produced no usable private path: it saw a
	// private file it couldn't recognise (junk/BOM before -----BEGIN). Don't
	// stay silent: surface it.
	if key.PrivateKeyPath == "" {
		return append(results, AuditResult{
			KeyPath:  key.IdentityPath(),
			Severity: Warning,
			Category: CategoryKey,
			Message:  "Private key present but not recognized",
			Fix:      "Ensure the key is valid PEM with no data before -----BEGIN",
		})
	}

	if data, err := os.ReadFile(key.PrivateKeyPath); err != nil {
		results = append(results, AuditResult{
			KeyPath:  key.PrivateKeyPath,
			Severity: Warning,
			Category: CategoryKey,
			Message:  "Make sure file exists and not damaged",
			Fix:      "chmod 600 " + shellPath(key.PrivateKeyPath) + " and make sure file exists",
		})

	} else {
		_, err := ssh.ParseRawPrivateKey(data)

		var passphraseErr *ssh.PassphraseMissingError
		switch {
		case errors.As(err, &passphraseErr):
			// key is protected: OK
		case err == nil:
			results = append(results, AuditResult{
				KeyPath:  key.PrivateKeyPath,
				Severity: Critical,
				Category: CategoryKey,
				Message:  "Private key must have passphrase",
				Fix:      "Use Keyward to generate a new Ed25519 key",
			})
		default:
			results = append(results, AuditResult{
				KeyPath:  key.PrivateKeyPath,
				Severity: Warning,
				Category: CategoryKey,
				Message:  "Could not parse private key",
				Fix:      "Check that the key file is valid and not corrupted",
			})
		}
	}

	return results
}

func checkAlgorithm(key keys.Key) []AuditResult {
	var results []AuditResult

	if key.Algorithm != "" {
		if key.Algorithm == "ssh-dss" {
			keyPath := key.IdentityPath()
			results = append(results, AuditResult{
				KeyPath:  keyPath,
				Severity: Critical,
				Category: CategoryKey,
				Message:  "Algorithm is too unreliable",
				Fix:      "Use Keyward to generate a new Ed25519 key",
			})
		}
	}

	return results
}

func checkBitSize(key keys.Key) []AuditResult {
	var results []AuditResult
	keyPath := key.IdentityPath()

	if key.Algorithm == "ssh-rsa" {
		switch {
		case key.BitSize == 0:
			return nil

		case key.BitSize < 2048:
			results = append(results, AuditResult{
				KeyPath:  keyPath,
				Severity: Critical,
				Category: CategoryKey,
				Message:  "Bit size must be at least 2048, better >=4096",
				Fix:      "Use Keyward to generate a new Ed25519 key",
			})

		case key.BitSize == 2048:
			results = append(results, AuditResult{
				KeyPath:  keyPath,
				Severity: Warning,
				Category: CategoryKey,
				Message:  "Bit size should be greater than 2048",
				Fix:      "Use Keyward to generate a new Ed25519 key",
			})

		case 2048 < key.BitSize && key.BitSize < 4096:
			results = append(results, AuditResult{
				KeyPath:  keyPath,
				Severity: Info,
				Category: CategoryKey,
				Message:  "Bit size should be >= 4096",
				Fix:      "Use Keyward to regenerate this key with 4096 bits",
			})

		case key.BitSize >= 4096:
			return nil
		}

	}
	return results
}

func checkPermissions(key keys.Key) []AuditResult {
	var results []AuditResult

	if !key.IsPublicOnly {
		// An unparsed private file is already reported by checkPassphrase.
		if key.PrivateKeyPath == "" {
			return results
		}

		if stat, err := os.Stat(key.PrivateKeyPath); err != nil {
			results = append(results, AuditResult{
				KeyPath:  key.PrivateKeyPath,
				Severity: Warning,
				Category: CategoryKey,
				Message:  "Private key does not exist or damaged",
				Fix:      "Make sure file exists and not damaged",
			})
		} else if posixPermsEnforceable() && stat.Mode().Perm()&0o077 != 0 {
			// Only group/other access matters, as for ssh itself: a read-only
			// 0400 key is stricter than 0600, not a finding.
			results = append(results, AuditResult{
				KeyPath:  key.PrivateKeyPath,
				Severity: Critical,
				Category: CategoryKey,
				Message:  "Private key is accessible by group/others",
				Fix:      "chmod 600 " + shellPath(key.PrivateKeyPath),
			})
		}
	}

	return results
}

func checkAge(key keys.Key) []AuditResult {
	var results []AuditResult
	keyPath := key.IdentityPath()

	if !key.ModifiedAt.IsZero() {
		if time.Since(key.ModifiedAt) > maxKeyAge {
			fix := "Use Keyward to rotate this key"
			if !keys.Algorithm(key.Algorithm).IsValid() {
				// Keyward can only rotate into Ed25519 or RSA.
				fix = "Generate a new Ed25519 key with Keyward and replace this one"
			}
			results = append(results, AuditResult{
				KeyPath:  keyPath,
				Severity: Warning,
				Category: CategoryKey,
				Message:  "Key is too old",
				Fix:      fix,
			})
		}
	}
	return results
}

// checkPublicHalf reports a .pub that belongs to another key than the private
// file next to it, as a rotation or restore interrupted between the two leaves
// it. A protected PEM key does not reveal its public half and is not checked.
func checkPublicHalf(key keys.Key) []AuditResult {
	if key.PrivateKeyPath == "" || key.PublicKeyPath == "" {
		return nil
	}
	data, err := os.ReadFile(key.PrivateKeyPath)
	if err != nil {
		return nil
	}
	defer crypto.ZeroBytes(data)
	own := publicHalf(data)
	if own == nil {
		return nil
	}
	pubData, err := os.ReadFile(key.PublicKeyPath)
	if err != nil {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(pubData)
	if err != nil {
		return nil
	}
	if cert, ok := pub.(*ssh.Certificate); ok {
		pub = cert.Key
	}
	if bytes.Equal(own.Marshal(), pub.Marshal()) {
		return nil
	}
	fix := "Write the right one: ssh-keygen -y -f " + shellPath(key.PrivateKeyPath) + " > " + shellPath(key.PublicKeyPath)
	if runtime.GOOS == "windows" {
		// Windows PowerShell redirects as UTF-16, which ssh cannot read, and
		// cmd.exe does not expand the ~ the TUI shows.
		fix = "Write the right one with ssh-keygen -y, in cmd.exe rather than PowerShell"
	}
	return []AuditResult{{
		KeyPath:  key.IdentityPath(),
		Severity: Warning,
		Category: CategoryKey,
		Message:  "Public key file does not match the private key",
		Fix:      fix,
	}}
}

// publicHalf returns the public key of a private key file, or nil when the
// file does not give it away without a passphrase.
func publicHalf(data []byte) ssh.PublicKey {
	raw, err := ssh.ParseRawPrivateKey(data)
	var protected *ssh.PassphraseMissingError
	if errors.As(err, &protected) {
		return protected.PublicKey
	}
	if err != nil {
		return nil
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil
	}
	return signer.PublicKey()
}

// certExpiryNotice is how long before its end a certificate is worth mentioning.
const certExpiryNotice = 14 * 24 * time.Hour

// checkCertificate reports an SSH certificate that has expired or is about to.
// A certificate file is listed as a public-only key whose type ends in
// -cert-v01@openssh.com.
func checkCertificate(key keys.Key) []AuditResult {
	if !strings.HasSuffix(key.Algorithm, "-cert-v01@openssh.com") || key.PublicKeyPath == "" {
		return nil
	}
	data, err := os.ReadFile(key.PublicKeyPath)
	if err != nil {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil
	}
	if certForAnotherKey(key.PublicKeyPath, cert) {
		return []AuditResult{{
			KeyPath:  key.IdentityPath(),
			Severity: Warning,
			Category: CategoryKey,
			Message:  "SSH certificate is for another key than " + filepath.Base(certStem(key.PublicKeyPath)),
			Fix:      "Request a new certificate for this key from your CA (after a rotation the old one no longer fits)",
		}}
	}
	if cert.ValidBefore == ssh.CertTimeInfinity {
		return nil
	}
	// A value past the int64 range is as good as forever.
	if cert.ValidBefore > 1<<62 {
		return nil
	}
	end := time.Unix(int64(cert.ValidBefore), 0)
	result := AuditResult{
		KeyPath:  key.IdentityPath(),
		Category: CategoryKey,
		Fix:      "Request a new certificate from your CA",
	}
	switch left := time.Until(end); {
	case left <= 0:
		result.Severity = Warning
		result.Message = "SSH certificate expired on " + end.Format("2006-01-02")
	case left <= certExpiryNotice:
		result.Severity = Info
		result.Message = "SSH certificate expires on " + end.Format("2006-01-02")
	default:
		return nil
	}
	return []AuditResult{result}
}

// certStem is the key path a <name>-cert.pub file belongs to.
func certStem(certPath string) string {
	return strings.TrimSuffix(certPath, "-cert.pub")
}

// certForAnotherKey reports whether the key next to a <name>-cert.pub file,
// read from <name>.pub, is not the one the certificate was issued for. ssh
// pairs the two by name, so such a certificate is never usable.
func certForAnotherKey(certPath string, cert *ssh.Certificate) bool {
	stem := certStem(certPath)
	if stem == certPath {
		return false
	}
	data, err := os.ReadFile(stem + ".pub")
	if err != nil {
		return false
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return false
	}
	return !bytes.Equal(pub.Marshal(), cert.Key.Marshal())
}

// checkDuplicateKeys reports files that hold the same key. Metadata is stored
// per fingerprint, so such copies share their tags and notes.
func checkDuplicateKeys(allKeys []keys.Key) []AuditResult {
	var results []AuditResult
	first := map[string]string{}
	for _, key := range allKeys {
		if key.Fingerprint == "" {
			continue
		}
		path := key.IdentityPath()
		orig, seen := first[key.Fingerprint]
		if !seen {
			first[key.Fingerprint] = path
			continue
		}
		results = append(results, AuditResult{
			KeyPath:  path,
			Severity: Info,
			Category: CategoryKey,
			Message:  "Same key as " + filepath.Base(orig),
			Fix:      "Remove the copy you do not use; both share one set of tags and notes",
		})
	}
	return results
}

func checkStrictHostKeyChecking(cfg *config.Config) []AuditResult {
	var results []AuditResult
	for _, scope := range configScopes(cfg) {
		if value, found := config.GetParamWithLine(scope, "StrictHostKeyChecking"); found {
			if config.DisablesHostKeyChecking(value[0].Value) {
				results = append(results, AuditResult{
					KeyPath:  cfg.Path,
					Line:     value[0].Line,
					Severity: Warning,
					Category: CategoryConfig,
					Message:  "StrictHostKeyChecking is disabled for " + scopeName(scope),
					Fix:      "Set StrictHostKeyChecking to 'accept-new' in config",
				})
			}
		}
	}
	return results
}

// identityFiles returns every IdentityFile value in the config, the global block
// included: a key declared before the first Host applies to every host.
func identityFiles(cfg *config.Config) []string {
	var paths []string
	for _, scope := range configScopes(cfg) {
		values, _ := config.GetParam(scope, "IdentityFile")
		paths = append(paths, values...)
	}
	return paths
}

func checkIdentityFileExists(cfg *config.Config) []AuditResult {
	var results []AuditResult

	for _, path := range identityFiles(cfg) {
		expandedPath, ok := config.ExpandPath(path)
		if !ok {
			continue
		}
		if _, err := os.Stat(expandedPath); err != nil {
			results = append(results, AuditResult{
				KeyPath:  expandedPath,
				Severity: Warning,
				Category: CategoryConfig,
				Message:  "Identity file does not exist",
				Fix:      "Check that the key exists at " + expandedPath + " or update IdentityFile in config",
			})
		}
	}
	return results
}

func newCheckKeyLinkedToHost(allKeys []keys.Key) ConfigCheck {
	return func(cfg *config.Config) []AuditResult {
		linkedPaths := make(map[string]bool)

		for _, path := range identityFiles(cfg) {
			if expanded, ok := config.ExpandPath(path); ok {
				linkedPaths[filepath.Clean(expanded)] = true
			}
		}

		var results []AuditResult
		for _, key := range allKeys {
			// A file that is not a readable key and has no .pub (no
			// fingerprint) is not known to be a key: advice to link it is noise.
			if !key.IsPublicOnly && key.Fingerprint != "" {
				path := key.IdentityPath()
				// ssh takes the private key for an IdentityFile naming the .pub.
				linked := linkedPaths[filepath.Clean(path)] ||
					key.PublicKeyPath != "" && linkedPaths[filepath.Clean(key.PublicKeyPath)]
				if !linked && !keys.IsDefaultIdentity(path) {
					results = append(results, AuditResult{
						KeyPath:  path,
						Severity: Info,
						Category: CategoryKey,
						Message:  "key not linked to any host",
						Fix:      "Link this key to a host in config using IdentityFile",
					})
				}
			}
		}
		return results
	}
}

func newCheckSSHDirPermissions(dir string) SystemCheck {
	return func() []AuditResult {
		var results []AuditResult

		stat, err := os.Stat(dir)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			results = append(results, AuditResult{
				KeyPath:  dir,
				Severity: Warning,
				Category: CategorySystem,
				Message:  "Can't check permissions on this directory",
				Fix:      "Check that " + dir + " is accessible",
			})
		} else if posixPermsEnforceable() && stat.Mode().Perm() != 0700 {
			results = append(results, AuditResult{
				KeyPath:  dir,
				Severity: Critical,
				Category: CategorySystem,
				Message:  "Permissions must be 0700",
				Fix:      "chmod 0700 " + shellPath(dir),
			})
		}

		return results
	}
}

func checkSSHAgent() []AuditResult {
	var results []AuditResult

	// The Windows OpenSSH agent listens on a named pipe and sets no
	// SSH_AUTH_SOCK, so the variable says nothing about it there.
	if runtime.GOOS == "windows" {
		return nil
	}
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return append(results, AuditResult{
			Severity: Info,
			Category: CategorySystem,
			Message:  "ssh-agent not running",
			Fix:      "Start ssh-agent: eval $(ssh-agent -s)",
		})
	}
	// Anyone who can connect to the socket can use the loaded keys. An open
	// socket is still safe below a directory only its owner can enter, such
	// as ~/Library for agents that keep theirs in an app container.
	info, err := os.Stat(sock)
	if err != nil || info.Mode().Perm()&0o077 == 0 {
		return results
	}
	if !behindPrivateDir(sock) {
		results = append(results, AuditResult{
			KeyPath:  sock,
			Severity: Warning,
			Category: CategorySystem,
			Message:  "ssh-agent socket is accessible by group/others",
			Fix:      "Restart ssh-agent so it creates its socket in a private directory",
		})
	}
	return results
}

// MessageSetAside is the finding about a file that exists only under the name
// an interrupted restore gave it, so it must be put back rather than removed.
const MessageSetAside = "Set aside by a restore, the original is missing"

// newCheckLeftoverFiles reports working files an interrupted write, rotation
// or restore left in the SSH dir. The key list and backups leave them out, so
// a private key they hold would otherwise sit there unseen.
func newCheckLeftoverFiles(dir string) SystemCheck {
	return func() []AuditResult {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil
		}
		var results []AuditResult
		for _, e := range entries {
			if e.IsDir() || !fsutil.IsLeftover(e.Name()) {
				continue
			}
			path := filepath.Join(dir, e.Name())
			if original, ok := strings.CutSuffix(path, fsutil.SetAsideSuffix); ok {
				if _, err := os.Lstat(original); errors.Is(err, os.ErrNotExist) {
					fix := "Put it back: mv " + shellPath(path) + " " + shellPath(original)
					if runtime.GOOS == "windows" {
						fix = "Rename it back to " + filepath.Base(original)
					}
					results = append(results, AuditResult{
						KeyPath:  path,
						Severity: Warning,
						Category: CategorySystem,
						Message:  MessageSetAside,
						Fix:      fix,
					})
					continue
				}
			}
			fix := "Check what it holds, then remove it: rm " + shellPath(path)
			if runtime.GOOS == "windows" {
				// cmd.exe has no rm and does not expand the ~ the TUI shows.
				fix = "Check what it holds, then remove it"
			}
			results = append(results, AuditResult{
				KeyPath:  path,
				Severity: Info,
				Category: CategorySystem,
				Message:  "Leftover file from an interrupted operation",
				Fix:      fix,
			})
		}
		return results
	}
}

// behindPrivateDir reports whether a directory on the way to path lets
// neither group nor others pass through it.
func behindPrivateDir(path string) bool {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if fi, err := os.Stat(dir); err == nil && fi.Mode().Perm()&0o011 == 0 {
			return true
		}
		if parent := filepath.Dir(dir); parent == dir {
			return false
		}
	}
}

// configScopes returns the Global block followed by every Host/Match block so a
// config check can scan the whole file uniformly.
func configScopes(cfg *config.Config) []*config.Block {
	scopes := make([]*config.Block, 0, len(cfg.Blocks)+1)
	scopes = append(scopes, &cfg.Global)
	for i := range cfg.Blocks {
		scopes = append(scopes, &cfg.Blocks[i])
	}
	return scopes
}

// scopeName says which connections the lines of a config scope apply to.
func scopeName(b *config.Block) string {
	switch {
	case b.IsGlobal:
		return "every host"
	case b.IsMatch:
		return "Match " + b.Pattern
	}
	return "Host " + b.Pattern
}

func checkForwardAgent(cfg *config.Config) []AuditResult {
	var results []AuditResult
	for _, scope := range configScopes(cfg) {
		if value, found := config.GetParamWithLine(scope, "ForwardAgent"); found {
			if on, _ := config.Flag(value[0].Value); on {
				results = append(results, AuditResult{
					KeyPath:  cfg.Path,
					Line:     value[0].Line,
					Severity: Warning,
					Category: CategoryConfig,
					Message:  "ForwardAgent is enabled for " + scopeName(scope),
					Fix:      "Avoid 'ForwardAgent yes'; forward per-connection with 'ssh -A' only to trusted hosts",
				})
			}
		}
	}
	return results
}

// referencesDevNull reports whether a UserKnownHostsFile value names /dev/null as
// one of its space-separated (and possibly quoted) paths, so a value like
// "/dev/null ~/.ssh/known_hosts" or "\"/dev/null\"" is still caught.
func referencesDevNull(value string) bool {
	for _, f := range strings.Fields(value) {
		if strings.Trim(f, `"'`) == "/dev/null" {
			return true
		}
	}
	return false
}

func checkUserKnownHostsDevNull(cfg *config.Config) []AuditResult {
	var results []AuditResult
	for _, scope := range configScopes(cfg) {
		values, _ := config.GetParamWithLine(scope, "UserKnownHostsFile")
		i := slices.IndexFunc(values, func(v config.ParamResult) bool { return referencesDevNull(v.Value) })
		if i >= 0 {
			results = append(results, AuditResult{
				KeyPath:  cfg.Path,
				Line:     values[i].Line,
				Severity: Critical,
				Category: CategoryConfig,
				Message:  "UserKnownHostsFile is /dev/null for " + scopeName(scope) + " (host-key verification disabled)",
				Fix:      "Remove 'UserKnownHostsFile /dev/null'; it disables host-key checking and enables MITM",
			})
		}
	}
	return results
}

// newCheckConfigPermissions verifies that ~/.ssh/config is not readable or
// writable by group/others (it can leak hostnames, usernames, ProxyCommands).
func newCheckConfigPermissions(sshDir string) SystemCheck {
	return func() []AuditResult {
		path := filepath.Join(sshDir, "config")

		stat, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return []AuditResult{{
				KeyPath:  path,
				Severity: Warning,
				Category: CategorySystem,
				Message:  "Can't check permissions on the SSH config",
				Fix:      "Check that " + path + " is accessible",
			}}
		}
		// The loaders treat an unreadable config like a missing one, so without
		// this the config checks would be skipped with nothing to show for it.
		f, err := os.Open(path)
		if err != nil {
			return []AuditResult{{
				KeyPath:  path,
				Severity: Warning,
				Category: CategorySystem,
				Message:  "SSH config can't be read, so its checks were skipped",
				Fix:      "Check that " + path + " is readable by your user",
			}}
		}
		_ = f.Close()
		if posixPermsEnforceable() && stat.Mode().Perm()&0o077 != 0 {
			return []AuditResult{{
				KeyPath:  path,
				Severity: Warning,
				Category: CategorySystem,
				Message:  "SSH config is accessible by group/others",
				Fix:      "chmod 600 " + shellPath(path),
			}}
		}
		return nil
	}
}
