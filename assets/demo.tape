# keyward full demo: setup, audit, key details, metadata, agent, rotation,
# config, new key, known hosts, backup and restore, themes
#
# Precondition:
#   cd assets && ./demo-setup.sh
#   go build -ldflags "-X main.version=1.2.0" -o /tmp/dev/keyward ../cmd/keyward
#   HOME=/tmp/dev vhs demo.tape
#
# Needs vhs 2+ (it plays the pauses back in real time) and ffmpeg.
Output demo.gif

Set Shell "bash"
Set FontSize 20
# 140 columns and up show the details pane next to the lists.
Set Columns 142
Set Rows 32
Set Padding 24
Set WindowBar Colorful
Set Theme "Catppuccin Mocha"
Set TypingSpeed 50ms

# --- hidden: sandbox HOME + truecolor so the gradient renders smoothly ---
# SSH_AUTH_SOCK is unset first: if this agent fails to start, the demo keys
# must not end up in yours.
Hide
Type `export HOME="/tmp/dev"; export COLORTERM=truecolor; export PS1="$ "; unset SSH_AUTH_SOCK; eval "$(ssh-agent -s)" >/dev/null; cd "$HOME"; clear`
Enter
Sleep 500ms
Show

Type "./keyward"
Enter
Wait+Screen /Create your vault/
Sleep 700ms

# ── first run: create the encrypted vault ────────────────────────────────
Type@30ms "demo-vault-42"
Enter
Type@30ms "demo-vault-42"
Enter
Sleep 400ms
Enter
Wait+Screen /3 keys/
Sleep 1500ms

# ── browse the keys: the pane on the right follows the cursor ────────────
Down
Sleep 600ms
Down
Sleep 1600ms

# ── audit: grade C, open the CRITICAL key from its finding ───────────────
Tab
Sleep 2200ms
Enter
Sleep 1600ms

# ── edit metadata: toggle tags, write a note ─────────────────────────────
Type "e"
Sleep 500ms
Right
Right
Space
Sleep 250ms
Right
Space
Sleep 250ms
Down
Type@35ms "legacy deploy key"
Sleep 300ms
Tab
Sleep 300ms
Enter
Sleep 1000ms

# ── load it into the ssh-agent ───────────────────────────────────────────
Type "A"
Wait+Screen /added to ssh-agent/
Sleep 1400ms

# ── rotate it: a new 4096-bit RSA key with a passphrase ──────────────────
Type "r"
Sleep 500ms
Enter
Type@30ms "rotated-pass"
Enter
Type@30ms "rotated-pass"
Enter
Sleep 500ms
Enter
Wait+Screen@30s /key rotated/
Sleep 2000ms
Escape
Sleep 900ms

# ── config: filter hosts; a port out of range is refused ─────────────────
Type "3"
Sleep 1100ms
Type "/"
Type@90ms "sta"
Sleep 500ms
Enter
Sleep 300ms
Enter
Sleep 300ms
Down
Down
Sleep 300ms
Type "e"
Sleep 300ms
Type "00"
Enter
Wait+Screen /port must be/
Sleep 1800ms
Backspace 2
Sleep 200ms
Enter
Sleep 500ms

# ── fix what the audit found: host key checking, then agent forwarding ───
Down
Sleep 300ms
Type "e"
Sleep 200ms
Backspace 2
Type "accept-new"
Enter
Sleep 900ms
Escape
Sleep 300ms
Escape
Sleep 400ms
Up
Sleep 300ms
Enter
Sleep 300ms
Down 3
Sleep 300ms
Type "t"
Sleep 1100ms
Escape
Sleep 400ms
Type "s"
Sleep 1000ms
Type "y"
Wait+Screen /config saved/
Sleep 1500ms

# ── a new protected ed25519 key ──────────────────────────────────────────
Type "1"
Sleep 600ms
Type "a"
Sleep 600ms
Enter
Ctrl+U
Type "ci_ed25519"
Enter
Enter
Type "ci@deploy"
Enter
Type@30ms "s3cret-pass"
Enter
Type@30ms "s3cret-pass"
Enter
Enter
Sleep 500ms
Enter
Wait+Screen /generated/
Sleep 1500ms

# ── known hosts: forget one ──────────────────────────────────────────────
Type "4"
Sleep 900ms
Down
Sleep 300ms
Down
Sleep 700ms
Type "d"
Sleep 1100ms
Type "y"
Wait+Screen /forgot/
Sleep 1000ms

# ── back up, then restore ────────────────────────────────────────────────
Type "5"
Sleep 700ms
Type "a"
Wait+Screen /backup saved/
Sleep 1400ms
Type "r"
Sleep 1800ms
Type "y"
Wait+Screen /restored from/
Sleep 1300ms

# ── themes ───────────────────────────────────────────────────────────────
Type "6"
Sleep 500ms
Down 3
Sleep 400ms
Right
Sleep 1300ms
Left
Sleep 700ms

# ── the audit again: grade A ─────────────────────────────────────────────
Type "2"
Sleep 3500ms

Hide
Ctrl+C
Sleep 300ms
Type "ssh-agent -k"
Enter
Sleep 300ms
