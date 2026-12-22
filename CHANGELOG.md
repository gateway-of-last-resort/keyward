# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] - 2026-12-22

The terminal UI is rebuilt so that every screen works the same way and fills the
terminal, the config editor checks the file as you edit, the audit has new
checks, and several ways to lose a key or an edit are closed. The vault and
backup formats are unchanged. Command-line output gains two optional JSON
fields, and some of its messages read differently.

### Added

- **Themes.** Settings offers `default`, `dark`, `light` (for a light terminal)
  and `high contrast` (the terminal's own colours, on a dark or a light one).
- **`?` lists every key** that works on the current screen.
- **A details pane on wide terminals.** From 140 columns, SSH Keys, Audit and
  Known Hosts show the selected row's details next to the list.
- **The config editor checks the file as you edit.** A count of errors and
  warnings sits next to the file name, a host or line with a finding carries a
  mark, and the message appears for the line the cursor is on. It reports an
  out-of-range `Port`, a missing or group-readable `IdentityFile`, an invalid
  `ForwardAgent` or `StrictHostKeyChecking` value, and a value that has no
  effect because an earlier block or a line before the first `Host` already sets
  it (ssh keeps the first value it finds).
- **Find hosts with `/`, duplicate one with `C` and reorder them with `J`/`K`**
  in the config editor. Order matters to ssh and could only be changed in
  another editor.
- **Audit findings can be filtered and acted on.** Each names its file; `/`
  filters, `enter` opens the key, `c` copies the path, and `d` removes a working
  file left by an interrupted operation.
- **Config findings say where the problem is:** the file, the line and the
  `Host` or `Match` block. `keyward audit` prints `path:line`, and `--json` has
  `key_path` and a new `line` field for them.
- **The audit reports an expired SSH certificate,** one that expires within 14
  days, and one that was issued for another key.
- **The audit reports a public key file that does not match its private key,**
  with the command that writes the right one. An interrupted rotation or restore
  can leave such a pair, and copying the public key then copies the wrong one. A
  passphrase-protected key in the old PEM format cannot be checked.
- **The audit reports two files holding the same key.** Such copies share one
  set of tags and notes.
- **The audit reports an ssh-agent socket that group or others can reach,** and
  working files an interrupted write, rotation or restore left in `~/.ssh`.
- **Known Hosts can be filtered,** and `enter` shows an entry in full.
- **Key details list the hosts that use the key,** read from the `IdentityFile`
  lines in the config, and say when ssh offers the key by its default name.
  Files pulled in with `Include` are not read yet, so hosts defined there are
  missing here, and the audit can call their keys not linked.
- **Copying works without a clipboard tool, also over ssh.** When there is no
  system clipboard, Keyward asks the terminal to copy (OSC 52). Some terminals
  ignore the request, and Keyward cannot tell.
- **RSA has its own bit size field** in the new key form. It used to share the
  comment field, so a key could not have both a comment and a chosen size.
- **`keyward list --json` marks a file that is not a recognized key** with
  `"unparsed": true`.

### Changed

- **The same keys do the same thing on every screen.** `a` adds, `i` imports,
  `e` edits, `d` deletes, `c` copies to the clipboard, `esc` closes the top
  form, question or view, and `1` to `6` or `tab` switch screens. `g`/`G` and
  `pgup`/`pgdn` work in every list, and no list wraps around at its ends.
- **Generate is no longer a screen of its own.** A new key is `a` on SSH Keys,
  and a new backup is `a` on Backup instead of `b`.
- **Questions are answered with `y` or `n`.** Pressing the same key twice no
  longer confirms, so a repeated `d` cannot delete a key. Saving the config asks
  too.
- **`q` quits from every screen,** not only from SSH Keys, and `esc` no longer
  jumps back there.
- **Keyward fills the terminal** instead of stopping at 120 columns, and asks
  for at least 80x24. A smaller window shows its size and what is needed.
- **Screens keep their cursor, filter and scroll position** when you switch
  between them.
- **Paths are shown as `~/…`,** and the key list names keys relative to the SSH
  directory.
- **A form shows an error under the field it is about,** and anything that takes
  time shows a spinner and ignores other keys until it is done.
- **A backup offers to save unsaved config edits first,** since it would miss
  them otherwise. The Backup list shows each backup's date and size.
- **Rotating a key with no passphrase asks first.** Leaving both fields empty
  used to write an unencrypted key without a word. The result now says where the
  old key pair is kept.
- **Keys with ssh's default names are not reported as unused.** `id_ed25519`,
  `id_rsa` and the like are offered by ssh without any `IdentityFile`.
- **`ForwardAgent` accepts a socket path or a `$VARIABLE`,** and
  `AddKeysToAgent` accepts a lifetime such as `1h`. `ForwardAgent ask` is no
  longer accepted: ssh has no such value and would treat it as a socket path.
- **More ssh_config keywords are recognized,** among them `TCPKeepAlive`,
  `UseKeychain`, `ConnectionAttempts`, `GlobalKnownHostsFile` and `IPQoS`. A
  commented-out line with one of them could not be switched back on. Values such
  as `CanonicalizeHostname always` are accepted too.
- **An unknown keyword is a notice, not an error.** The config editor adds a
  keyword it does not know as written and says so, instead of refusing it.
- **Working files left by an interrupted write, rotation or restore are not
  listed as keys** and are left out of backups.
- **The audit no longer flags a read-only private key.** A key at `0400` is
  stricter than `0600`, yet it was reported as Critical with the advice to
  `chmod 600`. Only group or other access is a finding now, as for ssh itself.
- **On Windows the audit no longer reports "ssh-agent not running".** The
  OpenSSH agent there listens on a named pipe that Keyward does not use; see the
  Windows notes in SECURITY.md.
- **RSA keys are limited to 16384 bits,** as in `ssh-keygen`. A size such as
  `100000` started a generation that would not finish.
- **`keyward backup --out` also names the copy it keeps** in
  `~/.keyward/backups`, and an empty `--out` is an error instead of being
  ignored.
- **`golang.org/x/crypto` 0.59.0.**

### Fixed

#### Keys and data

- **A backup works when `~/.ssh` is a symlink to a directory.** It used to
  report success and contain no keys.
- **`keyward import --force` cannot lose the key it replaces.** If the public
  half could not be written, the existing private key had already been
  overwritten and was then removed.
- **Creating a config cannot replace one that exists.** A config Keyward could
  not read was shown as missing, and creating one put an empty file in its
  place.
- **Quitting, or restoring a backup, warns about unsaved config edits.** They
  used to be dropped without a word.
- **Saving the config no longer discards changes made outside Keyward.** A file
  edited by another program while the editor was open was overwritten with the
  editor's older copy. The editor now asks before overwriting it.
- **Editing a long config value keeps all of it.** Anything past 512 characters
  was cut.
- **Damaged metadata no longer locks the vault.** If neither `metadata.age` nor
  its backup can be read, the file is set aside as `metadata.age.damaged-<time>`
  and the vault opens without tags and notes.
- **Deleting or rotating one of two files that hold the same key keeps the tags
  and note of the other.** Metadata is stored per key, and removing either copy
  used to erase it for both.
- **An interrupted restore no longer leaves a key only under another name.** Each
  file was first moved aside as `*.pre-restore`; the restored one now replaces it
  in one step. If an earlier version left such a file and its original is
  missing, the audit says how to put it back.
- **Restore keeps symlinks.** A `~/.ssh/config` linked into a dotfiles tree was
  replaced by a regular file; it is now restored into the file the link points
  to, as a config save already did. A directory, or a link to one, is never
  replaced by a file.
- **Restore keeps file modification times,** so restored keys no longer look
  newly created to the key-age check.
- **Restore writes only `metadata.age` into the vault.** A crafted archive could
  place other files there, including a replacement `master.key`.
- **A backup leaves out files it could never restore.** Restore refuses any file
  over 64 MiB and any archive over 128 MiB, but backup creation had no such
  limits, so one stray large file in `~/.ssh` produced archives that failed to
  restore. Such a file is now skipped and named in the result, and an archive
  over the limit is not written.
- **An empty file left by an interrupted backup is not taken for a backup.** It
  counted towards the five that are kept and could push out a real one.
- **A failed metadata reload after a restore is reported,** and nothing is saved
  over the restored file until Keyward is restarted. A failed save of the SSH
  directory setting is reported too.
- **A second Enter during a master password change is ignored.** It started
  another change against the same file and could end in a false "wrong
  password".

#### Config and audit

- **A trailing `# comment` is read as a comment,** as ssh does. `Port 2222 #
  web` was reported as an invalid port, and the audit missed
  `StrictHostKeyChecking no # lab`.
- **Quoted values and `true`/`false` are read as ssh reads them,** so the audit
  sees `StrictHostKeyChecking "no"` and `ForwardAgent true`.
- **Blank lines and commented-out lines keep the file's line endings.** In a
  CRLF config a bare-LF blank line was rewritten on every save, and a line that
  was edited and then commented out was written with a bare LF and no indent.
- **An unreadable `~/.ssh/config` is reported by the audit** instead of being
  treated as absent, which skipped every config check without a word.
- **Commands the audit suggests can be pasted as they are.** Paths were not
  quoted, so the command for a key named `work laptop` acted on the key `work`.
- **A key named through its `.pub` in `IdentityFile` counts as linked.**
- **A damaged private key without a `.pub` shows up in the key list** as not
  recognized, with an audit warning, when it is named `id_*` or opens with a PEM
  private key header. It used to be left out, so the file sat in `~/.ssh`
  unseen.

#### Display and messages

- **Every screen fits the terminal,** with long paths, many entries, and wide
  characters such as CJK and emoji. Screens used to draw past the right or
  bottom edge even at 80x24.
- **The classic Windows console shows a whole frame.** Characters it cannot draw
  are replaced there. On every terminal, an emoji built from several characters
  is shown as its first one, because many terminals disagree on its width.
- **Control characters in config parameters, backup file names, messages and
  copied public keys are not sent to the terminal or the clipboard.** Host
  patterns and comments were already cleaned on screen.
- **Backup and restore errors say what went wrong** instead of a bare "failed to
  restore backup file". An archive that cannot be decrypted is reported as
  damaged or not a keyward backup, or as made with another master key.
- **ssh-agent messages name the cause:** a wrong passphrase, a public key given
  instead of a private one, or an `SSH_AUTH_SOCK` that nothing listens on.
- **`keyward list` and `keyward agent list` keep their columns aligned** with
  long paths and algorithm names such as `ecdsa-sha2-nistp256`.

## [1.1.0] - 2026-10-22

Fixes from a full code review of 1.0.3, several of which could lose or corrupt
data, and a reworked way the TUI reports what happened. The on-disk formats are
unchanged; `keyward list` now prints paths it used to leave blank.

### Added

- **One place for messages in the TUI.** Errors, notices, results and
  confirmation questions now appear in a single area just above the key hints,
  instead of replacing the hints or being scattered across screens. Errors stay
  until you leave the tab, notices and results fade after six seconds, and a long
  message wraps to at most three lines. Actions that used to finish silently now
  say so: a key generated, imported, rotated or deleted, added to ssh-agent, a
  host forgotten.

### Changed

- **Backup tab works like the other lists.** Backups are picked with the cursor
  and marked with the accent bar; `r` restores the selected one after a
  confirmation, with no number to type.
- **Confirmation questions name what they act on** (`delete host *?`,
  `restore from 2026-10-22_12-00-00.tar.age?`), and the key hints below turn
  yellow to show the answer keys.
- **Long lists scroll only when the cursor reaches the top or bottom edge.** The
  cursor used to stay pinned to the last row, so moving up scrolled the list
  instead of moving the cursor.
- **Rotation is offered only for Ed25519 and RSA keys,** the two kinds Keyward can
  generate. For other keys it failed every time; the audit now suggests
  generating a new Ed25519 key instead.
- **A key generated outside the SSH directory is not added to the list.** It used
  to appear and then vanish at the next rescan; a notice now says where it was
  saved.
- **`~` and relative paths work in Settings and in the generate form.** The SSH
  directory is stored as an absolute path, so it no longer depends on where
  Keyward is started.

### Fixed

- **Deleting one of two hosts with the same pattern deletes the selected one.**
  With two `Host *` blocks, deleting the second removed the first.
- **Quick metadata edits are no longer lost.** Saves run in the background and
  could finish out of order, leaving an older version on disk.
- **A crash right after rotating, generating, importing or restoring a key cannot
  leave an empty key file.** Key files and the directories around them are now
  flushed to disk before the old key is replaced.
- **An imported key is never paired with someone else's `.pub`.** A public half
  left at the destination gave the new key the wrong fingerprint; a mismatched
  `.pub` next to the source is now rejected.
- **Forgetting a host removes that host.** If `known_hosts` was rewritten after
  the tab opened, the line number could point at a neighbour; Keyward now refuses
  and reloads the list.
- **Saving keeps a symlinked `config` or `known_hosts` a symlink.** The file was
  replaced by a regular one, cutting it off from a dotfiles repository.
- **Backups include subdirectories of `~/.ssh`,** such as `config.d/` used with
  `Include`. They were silently left out.
- **Restore skips archive entries that are not regular files** or that point at
  the SSH or vault directory itself.
- **A config created with `n` survives switching tabs** before it is saved.
- **`keyward list` and `keyward agent list` print a path for every key.** Public-only
  keys had an empty path, and a private file Keyward cannot read was shown as
  unencrypted; it is now labelled `unparsed`.
- **The config editor keeps its cursor and the "saved" message after saving,** and
  a failure to prune old config backups is reported as a warning rather than as a
  failed save.
- **The audit understands `IdentityFile none`, quoted paths and `%` tokens**
  instead of reporting them as missing files.
- **`import --force` over an existing file leaves the key at `0600`,** whatever
  the replaced file's mode was.
- **`Host` and `Match` can no longer be added as parameters** or uncommented
  inside a block, which split the block once the file was read back.
- **Duplicating a `Match` block rewrites its header,** and adding or moving a block
  no longer drops the config's trailing newline.
- **Two backups made in the same second no longer overwrite each other,** and
  `backup --out` writes atomically at `0600`.
- **A leftover `master.key.bak` holding the old password is removed** once the
  vault unlocks with the new one.

### Security

- **Text read from disk can no longer drive the terminal.** Key comments, file
  names and `known_hosts` hosts are printed without control characters in both
  the TUI and the CLI; a crafted `.pub` could otherwise send escape sequences,
  for example to overwrite the clipboard.
- **The ssh-agent passphrase is cleared** from the TUI as soon as it is used.

## [1.0.3] - 2026-08-20

Three fixes carried over from the pre-1.0 review. No format or command-line
changes.

### Fixed

- **An `IdentityFile` written before the first `Host` is honoured.** Such a line
  applies to every host, but both checks that read `IdentityFile` walked the host
  blocks only. A key declared that way was reported as linked to no host, and a
  global `IdentityFile` pointing at a file that does not exist went unreported.
- **Restoring a backup keeps a public key readable.** Every restored file was
  clamped to owner-only, which is right for a private key but silently narrowed
  the `.pub` half from its usual `0644`. Public halves now keep the read bits
  they were archived with; the archive's mode is still never trusted, so a
  hostile mode is clamped as before.
- **A master key that cannot be read reports why.** The error from reading
  `master.key` was passed through unwrapped, so a permission problem surfaced as
  a bare system error that could not be told apart from a corrupt file. It now
  carries `ErrReadFailed`.

## [1.0.2] - 2026-07-26

Fixes found by testing the 1.0.1 build on Windows. Three of them were never
Windows-specific and applied to every platform.

### Fixed

- **A private file that cannot be recognized is no longer left behind on delete.**
  Such a file (junk or a BOM ahead of `-----BEGIN`, or one Keyward cannot read) is
  now tracked, so deleting the key removes it along with the public half. Before,
  only the `.pub` was removed, and since that is what made the pair discoverable,
  the private file then became invisible to Keyward while still sitting on disk.
- **Keys with no usable private key are named** in the key list, the detail
  heading and the search index. They used to render with an empty name, and the
  detail screen showed an empty modification date. The key is now identified by
  its private file where one exists, which also means a key referenced by
  `IdentityFile` is no longer falsely reported as linked to no host.
- **Add-to-agent and rotate refuse a key without a usable private key** instead of
  failing afterwards. Both only checked for a fingerprint, which a public-only key
  has, so `A` reported `open : no such file or directory` and `r` opened a form
  that could only end in an error.
- **Editing a line in a CRLF config keeps the file's line endings.** The rewritten
  line was always written with a bare `\n`, which left a CRLF file mixed. Lines
  that are not edited were already preserved byte-for-byte.
- **Comments render without corrupting the screen.** On a CRLF config the carriage
  return reached the terminal, moving the cursor to the start of the line and
  wiping the row already drawn there, including the host name in the neighbouring
  pane. Control characters are now stripped for display only; the file is untouched.
- **`keyward version` reports the version for `go install` builds.** The version
  was injected only at release time, so anyone installing with `go install` saw
  `dev`. It is now read from the module version the toolchain embeds. Builds from a
  working tree still report `dev`.
- **The audit no longer emits a pathless finding** for a key whose private half
  cannot be parsed. It reported the same file twice, once without a path.
- **The key list order is stable between runs.** Keys without a usable private
  path all compared equal while sorting, so their order followed map iteration.

## [1.0.1] - 2026-07-17

Config-editor fixes found while testing the 1.0.0 build on Linux.

### Fixed

- **Config editor** no longer collapses to a single host and a single parameter
  right after a save. Handling the post-save re-scan rebuilt the editor and the
  key list without restoring their size, so both rendered a one-row window until
  the next tab switch. Nothing was ever written incorrectly — the file on disk
  was always right.
- **Comment attribution** follows the file's layout: a run of comments directly
  above a `Host` describes that host, while a comment left below the last
  parameter — a commented-out setting, say — now stays with the block it was
  written under instead of surfacing under the next one.
- **Comments in the config editor** are legible (they were painted in the frame
  colour, near-invisible against the background) and show the cursor when
  selected, which the `t` toggle needs.

## [1.0.0] - 2026-07-15

First stable release. The on-disk formats (`master.key`, `metadata.age`, and
`.tar.age` backups) and the command-line interface are now covered by semantic
versioning: existing vaults keep working across all `1.x` releases, and a breaking
change to a format or flag would require a `2.0`.

No functional changes over 0.9.0. This milestone declares the stability contract
reached across the 0.5.1–0.9.0 line: a unified TUI, documented and versioned
on-disk formats, a documented Windows permission model, end-to-end and fuzz test
coverage, and a pre-1.0 correctness review.

## [0.9.0] - 2026-07-15

A correctness and robustness pass from a pre-1.0 review: config-parser edge cases,
TUI state bugs, and several vault-safety fixes.

### Fixed

- **Config parser** accepts the `Keyword = value` form (optional whitespace around
  `=`) and `Host=pattern`, and preserves mixed and CRLF line endings byte-for-byte
  on round-trip. Renaming a Match block rewrites its line instead of silently
  diverging from the file, and about 30 more ssh_config keywords are recognised.
- **Backup restore** reloads the in-memory metadata store, so restored tags and
  notes appear immediately and are no longer overwritten by the next save.
- **Key rotation** writes the new public key to the standard path for a
  private-only key (no orphaned temp file), and a weak RSA key can now be rotated
  (its size is clamped up to 4096).
- **Detail screen** shows audit findings for public-only keys, and deleting one
  targets the right key without touching a stray file in the working directory.
- The audit re-runs after a config save, and the Settings footer shows the actual
  build version instead of a hardcoded string.

### Security

- **Master-key recovery.** A crash during a password change could leave only a
  `master.key.bak`; the vault is now recovered from it instead of appearing absent
  and prompting a new identity that would orphan existing metadata and backups.
- The key-rotation `.bak` copy refuses a pre-planted symlink (`O_NOFOLLOW`), and
  the `UserKnownHostsFile /dev/null` audit check is no longer bypassed by extra
  paths or quotes.

### Changed

- The metadata store is snapshotted before the background save, preventing a rare
  concurrent-map crash on fast successive metadata edits.

## [0.8.0] - 2026-07-15

Test-hardening pass before the 1.0 stability sweep: end-to-end, fuzzing, and
full-program TUI coverage. Fuzzing surfaced and fixed a denial-of-service in the
master-key loader.

### Security

- **Bounded the argon2 parameters read from `master.key`.** A crafted or corrupt
  key file could request a huge KDF memory size and make the loader allocate
  gigabytes and hang on unlock. The parameters are now range-checked and an
  out-of-range header is rejected as corrupt. Found by the new fuzzer.

### Added

- End-to-end lifecycle test (init, generate, audit, backup, restore, verify),
  fuzz targets for the config parser and the `master.key` loader, and a
  full-program TUI navigation and render test. Tests only; no new runtime or test
  dependencies.

## [0.7.0] - 2026-07-14

Settles the Windows story on the path to 1.0: one documented model for how
permissions and durability behave where POSIX semantics do not apply.

### Changed

- **Windows permission audit** — the per-file POSIX permission checks (key
  `0600`, `~/.ssh` `0700`, config `0o077`) are consolidated so that on Windows
  they are skipped in favour of a single Info explaining that access is governed
  by NTFS ACLs. The audit now gives a meaningful result there instead of a silent
  skip; on Unix the checks are unchanged.
- **Documented the Windows model** — SECURITY.md gains a Platform notes section
  covering ACLs vs POSIX bits, the skipped directory fsync (writes stay atomic),
  and the no-op `O_NOFOLLOW` symlink guard (`O_EXCL` still applies).

## [0.6.0] - 2026-07-14

Establishes the on-disk format stability contract on the path to 1.0: the formats
are documented and a metadata schema version is now recorded so future changes can
migrate cleanly.

### Added

- **Metadata schema version** — `metadata.age` now records a `SchemaVersion`
  field. Stores written by earlier versions are read unchanged (as version 0), so
  the field is a forward-looking hook for backward-compatible migrations.

### Changed

- **Documented on-disk formats** — SECURITY.md now specifies the `master.key`,
  `metadata.age`, and backup `.tar.age` layouts and states the format-stability
  and migration policy (backward-compatible reads, versioned migrating changes)
  that takes effect from 1.0.

## [0.5.1] - 2026-07-06

Completes the selection-style redesign started in 0.5.0 so every screen shares
the mint accent-bar idiom.

### Changed

- **Detail-screen forms** — rotate, edit-metadata, and add-to-agent now use the
  mint accent-bar selection idiom instead of the old `>` field markers. The note
  editor shows focus by turning its own left strip mint rather than adding a bar.
- **Config editor** — host and parameter add/rename/edit inputs drop the `>`
  markers for the accent bar; the selected parameter's bar shows only while the
  Parameters column is active, and the Hosts list dims when focus is on
  Parameters (the selected host stays highlighted).
- **Unlock and first-run setup** screens — the password fields drop the `>`
  marker for the accent bar, matching the rest of the TUI.

## [0.5.0] - 2026-07-05

Keyward gains a known_hosts viewer and a cohesive pass over the TUI's selection
styling.

### Added

- **Known Hosts screen** — browse `~/.ssh/known_hosts` entries (host, key type,
  SHA256 fingerprint, `@revoked` / `@cert-authority` markers, hashed hosts) and
  forget a host with `d` (two-step confirm). The file is rewritten atomically
  with its original mode preserved and neighbouring lines left byte-for-byte
  unchanged. New tab between Generate and Backup.

### Changed

- **Unified selection style** across the list and form screens: a mint accent
  bar plus a brighter highlight replace the old dim rows and `>` field markers,
  and the "✓ OK" status is now a badge matching the severity pills.
- **SSH directory** is edited inline on the Settings screen (the separate editor
  screen is gone), with a bounded, horizontally-scrolling input so a long path
  never widens the frame.

### Fixed

- The key detail screen no longer renders a duplicated hint line while editing
  metadata, rotating, or adding to the agent; the hint now shows once in the
  status bar.

## [0.4.0] - 2026-07-05

Keyward gains a command-line interface for automation (CI, cron, scripts) and
rounds out the key lifecycle with import and ssh-agent support.

### Added

- **Command-line interface** — headless subcommands that reuse the same engine
  as the TUI:
  - `keyward audit [--json] [--fail-on=critical|warning|info]` — run the audit
    as text or JSON; `--fail-on` exits non-zero when a finding meets the
    threshold, for CI gating.
  - `keyward list [--json]` — list discovered SSH keys (alias `keys`).
  - `keyward import <path> [--force]` — copy an external key into `~/.ssh`.
  - `keyward agent add <key> [--passphrase-env VAR]` / `keyward agent list` —
    load a key into the ssh-agent and see what's loaded.
  - `keyward backup [--out <path>]` — write an encrypted backup; the master
    password comes from `$KEYWARD_PASSWORD` or a prompt.
- **Import keys** — bring an external key under management from the Keys screen
  (`i`) or the CLI; it's copied in with `0600` permissions and a `.pub`.
- **ssh-agent integration** — add a key to the agent from the key detail screen
  (`A`), with a "loaded" indicator; a matching CLI verb.
- **New audit checks** — SSH config file permissions, `ForwardAgent yes`, and
  `UserKnownHostsFile /dev/null`.

### Changed

- Non-fatal error banners auto-dismiss after a few seconds instead of lingering
  until the next keypress.

## [0.3.0] - 2026-07-05

A launch-focused release: a demo, trustworthy installs, and contributor
tooling. No changes to on-disk formats or behavior.

### Added

- A terminal demo GIF in the README, reproducible from a committed `demo.tape`
  and setup script under `assets/`.
- Homebrew install: `brew install gateway-of-last-resort/tap/keyward`.
- Release artifacts: `checksums.txt` is now signed with keyless cosign
  (Sigstore OIDC); see SECURITY.md for verification steps.
- `CONTRIBUTING.md` plus issue and pull-request templates.
- `golangci-lint` runs in CI.

### Fixed

- The release-binary install snippet in the README now resolves the correct
  OS/arch archive name (the old one failed on macOS and non-amd64 hosts).

### Changed

- README overhaul: a "Why Keyward?" section, a table of contents, and an
  accurate dependency description (age + x/crypto at the core; the Charm stack
  for the TUI).

## [0.2.0] - 2026-07-04

Cryptographic hardening and more honest backups. Existing `master.key` files are
upgraded automatically on the next unlock — no action needed.

### Added

- Test suite for the `crypto` package: master-key round-trips, header-parser
  boundary cases, and encrypt/decrypt error paths.

### Security

- The `master.key` header (argon2 parameters, salt, nonce) is now authenticated
  as AEAD associated data, so tampering with the stored KDF parameters is
  detected on unlock. This is format v2; v1 files are read and migrated in place
  automatically on the next successful unlock.
- Reject newlines and other control characters in SSH config values and host
  patterns, closing a potential directive-injection vector.
- Documented the residual memory window where the age identity passes through a
  non-zeroable Go string.

### Changed

- Backups are honest about partial results: `CreateBackup` reports files it
  couldn't read, backup pruning surfaces removal errors, and restore no longer
  swallows rollback failures.

## [0.1.5] - 2026-07-03

Reliability and security hardening from a full code audit. No file formats
changed; upgrading is drop-in.

### Fixed

- Launch with an empty key list when `~/.ssh` doesn't exist yet, instead of
  exiting with an error.
- Parse `Host`/`Match` lines and parameters separated by tabs — previously such
  hosts were invisible to the editor and edits landed in the wrong block.
- Changing the SSH directory no longer blanks the key list or persists an
  invalid path; the new directory is validated first.
- No more false CRITICAL permission findings on Windows, where POSIX mode bits
  don't apply.
- A successful config save is no longer shown in the error style after an
  earlier failure.
- Private keys that can't be parsed are now flagged instead of silently ignored.
- `Host` patterns are matched case-sensitively, consistent with OpenSSH.
- TUI layout: long paths on the generate screen and the config hint bar no
  longer stretch the frame.

### Security

- Ask for confirmation before a backup restore overwrites files in `~/.ssh`.
- Refuse to write generated keys through a symlink (`O_EXCL`/`O_NOFOLLOW`),
  closing a TOCTOU write-through.
- Harden backup restore: clamp restored file permissions, cap archive and
  per-file sizes, and use a robust path-traversal guard.
- Zero key passphrases in memory after use.
- Tighten permissions on a pre-existing vault directory to `0700`.

### Changed

- Durable atomic writes (`fsync` of file and directory) with correct `.bak`
  rollback across metadata, prefs, backups, master key, and config; metadata is
  now recovered from `.bak` when the primary file is corrupt, not only missing.
- Key rotation is crash-safe: the private key never disappears from its live
  name mid-rotation.
- Key generation runs asynchronously with a spinner, so the TUI no longer
  freezes (noticeably for RSA).

## [0.1.0] - 2026-06-13

Initial public release.

### Added

- **Key management** — discover, inspect, generate, rotate, and delete SSH keys
  (`ed25519` / `rsa`) from a keyboard-driven TUI, with fingerprints, comments,
  and per-key tags & notes.
- **SSH config editor** — edit `~/.ssh/config` host-by-host with keyword
  validation, comment toggling, and byte-identical round-trip serialization.
  Automatic config backups (last 5 retained).
- **Security audit** — graded A–F report covering weak keys, missing
  passphrases, file permissions, and risky config directives, each with a
  concrete `fix:` hint.
- **Encrypted backups** — age-encrypted `.tar.age` snapshots of `~/.ssh` plus
  key metadata, with in-app restore.
- **Encrypted metadata vault** — tags and notes encrypted at rest with a master
  key (argon2id → ChaCha20-Poly1305 → age X25519 identity).
- `--version` and `--help` flags.

[Unreleased]: https://github.com/gateway-of-last-resort/keyward/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/gateway-of-last-resort/keyward/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/gateway-of-last-resort/keyward/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/gateway-of-last-resort/keyward/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/gateway-of-last-resort/keyward/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/gateway-of-last-resort/keyward/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/gateway-of-last-resort/keyward/compare/v0.9.0...v1.0.0
[0.9.0]: https://github.com/gateway-of-last-resort/keyward/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/gateway-of-last-resort/keyward/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/gateway-of-last-resort/keyward/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/gateway-of-last-resort/keyward/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/gateway-of-last-resort/keyward/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/gateway-of-last-resort/keyward/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/gateway-of-last-resort/keyward/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/gateway-of-last-resort/keyward/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/gateway-of-last-resort/keyward/compare/v0.1.5...v0.2.0
[0.1.5]: https://github.com/gateway-of-last-resort/keyward/compare/v0.1.0...v0.1.5
[0.1.0]: https://github.com/gateway-of-last-resort/keyward/releases/tag/v0.1.0
