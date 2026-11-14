package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
)

// dominantEOL reports which line ending the file uses, for lines that have to be
// re-rendered because they were edited or newly added.
//
// Unchanged lines keep their own bytes (their '\r' lives inside Raw), so this
// only decides what a rewritten line looks like. Without it, editing a single
// parameter in a CRLF file wrote that one line with a bare '\n' and left the
// file mixed, which was reported on Windows 26.07.
func dominantEOL(original []byte) string {
	crlf := bytes.Count(original, []byte("\r\n"))
	lf := bytes.Count(original, []byte("\n")) - crlf
	if crlf > lf {
		return "\r\n"
	}
	return "\n"
}

// renderToken returns the text of one line, without its ending, plus the ending
// that must follow it. An unchanged token reproduces its original bytes exactly
// (Raw already holds any '\r'), so it is only ever separated by '\n'.
func renderToken(t Token, inBlock bool, eol string) (text, ending string) {
	if t.fromFile && (t.Raw != "" || t.Type == EMPTY) {
		return t.Raw, "\n"
	}
	if t.Raw != "" {
		return t.Raw, eol
	}
	if inBlock && t.Type == PARAM {
		return "    " + t.Key + t.Sep + t.Value, eol
	}
	return t.Key + t.Sep + t.Value, eol
}

// Serialize renders the config back to bytes, preserving original raw lines where unchanged.
func Serialize(c *Config) []byte {
	return serializeFile(c.Global.Tokens, c.Blocks, c.Original)
}

// serializeFile renders one file: the tokens before its first Host/Match and
// its blocks. original is that file's bytes as read, which decide the line
// ending for rewritten lines and whether the file ends with a newline.
func serializeFile(global []Token, blocks []Block, original []byte) []byte {
	eol := dominantEOL(original)

	type line struct{ text, ending string }
	lines := make([]line, 0, len(global))

	for _, token := range global {
		text, ending := renderToken(token, false, eol)
		lines = append(lines, line{text, ending})
	}
	lastEmpty := len(global) > 0 && global[len(global)-1].Type == EMPTY
	for _, block := range blocks {
		for _, token := range block.Tokens {
			text, ending := renderToken(token, true, eol)
			lines = append(lines, line{text, ending})
			lastEmpty = token.Type == EMPTY
		}
	}

	// A file's trailing newline is carried as a final empty token, so the last
	// line's ending is normally dropped rather than trimmed off the finished
	// string: trimming cannot tell a content '\r' from a CRLF ending. When edits
	// leave something else last (a block added or moved to the end), that token
	// takes the ending instead, so the file keeps ending with a newline.
	keepFinal := !lastEmpty && (len(original) == 0 || bytes.HasSuffix(original, []byte("\n")))
	var sb strings.Builder
	for i, l := range lines {
		sb.WriteString(l.text)
		if i < len(lines)-1 || keepFinal {
			sb.WriteString(l.ending)
		}
	}
	return []byte(sb.String())
}

func backup(path string) error {

	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}

	backupPath := filepath.Join(filepath.Dir(path), "config.bak")
	err = fsutil.WriteAtomic(backupPath, data, 0600)
	if err != nil {
		return err
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	backupDir := filepath.Join(home, ".keyward", "backups", "config")

	err = os.MkdirAll(backupDir, 0700)
	if err != nil {
		return err
	}

	historyPath, err := fsutil.ReserveName(backupDir, "config_"+time.Now().Format("2006-01-02_15-04-05"), ".bak")
	if err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(historyPath, data, 0600); err != nil {
		_ = os.Remove(historyPath)
		return err
	}
	return nil
}

func rotateBackup(dir string) error {

	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	backups := []string{}

	for _, file := range files {
		if !file.IsDir() {
			if strings.HasPrefix(file.Name(), "config_") {
				backups = append(backups, file.Name())
			}
		}
	}

	var errs []error
	if len(backups) > 5 {
		slices.Sort(backups)
		slices.Reverse(backups)
		toDelete := backups[5:]

		for _, name := range toDelete {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// ErrPruneFailed means the config was saved but old history copies could not be
// removed. Callers should report it as a warning, not as a failed save.
var ErrPruneFailed = errors.New("config saved, but old backups could not be removed")

// ErrChangedOnDisk means the file no longer holds what was loaded from it:
// something else wrote it in the meantime, and saving would discard that.
var ErrChangedOnDisk = errors.New("config changed on disk since it was loaded")

// Save writes c to disk like Overwrite, unless the file was modified since it
// was loaded, in which case nothing is written and ErrChangedOnDisk is returned.
func Save(c *Config) error {
	if current, err := os.ReadFile(c.Path); err == nil && !bytes.Equal(current, c.Original) {
		return ErrChangedOnDisk
	}
	return Overwrite(c)
}

// Overwrite serialises c to disk, creates backups, rotates old backup copies, and clears Modified.
// Once the file is written the save has happened: a pruning failure after that
// comes back wrapped in ErrPruneFailed with Modified and Original already updated.
func Overwrite(c *Config) error {
	data := Serialize(c)
	if err := saveFile(c.Path, data); err != nil {
		return err
	}
	c.Modified = false
	c.Original = data

	if err := pruneHistory(); err != nil {
		return fmt.Errorf("%w: %w", ErrPruneFailed, err)
	}
	return nil
}

// saveFile backs up the current contents of path and atomically replaces them
// with data.
func saveFile(path string, data []byte) error {
	if err := backup(path); err != nil {
		return err
	}
	return fsutil.WriteAtomic(path, data, 0600)
}

// pruneHistory keeps only the newest config history copies.
func pruneHistory() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	return rotateBackup(filepath.Join(home, ".keyward", "backups", "config"))
}
