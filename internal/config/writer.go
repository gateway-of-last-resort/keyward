package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gateway-of-last-resort/keyward/internal/fsutil"
)

// dominantEOL reports which line ending the file uses, for lines that have to be
// re-rendered because they were edited or newly added.
//
// Unchanged lines keep their own bytes (their '\r' lives inside Raw), so this
// only decides what a rewritten line looks like.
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
		return "    " + t.Key + t.Sep + t.Value + t.Comment, eol
	}
	return t.Key + t.Sep + t.Value + t.Comment, eol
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
	endsInNewline := len(original) == 0 || bytes.HasSuffix(original, []byte("\n"))
	keepFinal := !lastEmpty && endsInNewline
	// A blank CRLF line that edits left last stands in for the trailing newline
	// too, but its own '\r' would then end the file without its '\n'.
	if lastEmpty && endsInNewline && len(lines) > 0 && lines[len(lines)-1].text == "\r" {
		lines[len(lines)-1].text = ""
	}
	var sb strings.Builder
	for i, l := range lines {
		sb.WriteString(l.text)
		if i < len(lines)-1 || keepFinal {
			sb.WriteString(l.ending)
		}
	}
	return []byte(sb.String())
}

// historyStamp is the time format in history copy names.
const historyStamp = "2006-01-02_15-04-05"

// keepHistory is how many history copies are kept per file.
const keepHistory = 5

// ErrNoHistoryDir means a save was asked for without a directory for the
// history copies, which every save writes before it replaces the file.
var ErrNoHistoryDir = errors.New("no directory for config history copies")

// writeHistory copies the current contents of path into historyDir as
// <name>_<time>.bak, where name is the file's base name. A missing file has
// nothing to keep.
func writeHistory(path, historyDir string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	if err := os.MkdirAll(historyDir, 0700); err != nil {
		return err
	}
	historyPath, err := fsutil.ReserveName(historyDir, filepath.Base(path)+"_"+time.Now().Format(historyStamp), ".bak")
	if err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(historyPath, data, 0600); err != nil {
		_ = os.Remove(historyPath)
		return err
	}
	return nil
}

// historyName matches the history copies of the file named name, and only
// those: a copy of "config" must not be counted with one of "config_work".
func historyName(name string) *regexp.Regexp {
	return regexp.MustCompile(`^` + regexp.QuoteMeta(name) + `_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_\d{2})?\.bak$`)
}

// pruneHistory keeps the newest keepHistory history copies of the file named
// name in dir. Names sort by time, the "_NN" suffix after the bare stamp.
func pruneHistory(dir, name string) error {
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	match := historyName(name)
	var copies []string
	for _, f := range files {
		if !f.IsDir() && match.MatchString(f.Name()) {
			copies = append(copies, f.Name())
		}
	}
	if len(copies) <= keepHistory {
		return nil
	}
	slices.Sort(copies)
	var errs []error
	for _, n := range copies[:len(copies)-keepHistory] {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			errs = append(errs, err)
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
func Save(c *Config, historyDir string) error {
	if current, err := os.ReadFile(c.Path); err == nil && !bytes.Equal(current, c.Original) {
		return ErrChangedOnDisk
	}
	return Overwrite(c, historyDir)
}

// Overwrite writes c to disk and clears Modified. The previous contents go to
// <file>.bak next to it and to a history copy in historyDir, of which the
// newest five are kept. Once the file is written the save has happened: a
// pruning failure after that comes back wrapped in ErrPruneFailed with
// Modified and Original already updated.
func Overwrite(c *Config, historyDir string) error {
	data := Serialize(c)
	if err := saveFile(c.Path, data, historyDir, true); err != nil {
		return err
	}
	c.Modified = false
	c.Original = data

	if err := pruneHistory(historyDir, filepath.Base(c.Path)); err != nil {
		return fmt.Errorf("%w: %w", ErrPruneFailed, err)
	}
	return nil
}

// saveFile keeps the current contents of path, then atomically replaces them
// with data. sibling also leaves a <file>.bak next to it; an included file
// gets none, because a glob like "Include config.d/*" would read it as config.
func saveFile(path string, data []byte, historyDir string, sibling bool) error {
	if historyDir == "" {
		return ErrNoHistoryDir
	}
	if err := writeHistory(path, historyDir); err != nil {
		return err
	}
	if sibling {
		if old, err := os.ReadFile(path); err == nil {
			if err := fsutil.WriteAtomic(path+".bak", old, 0600); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return fsutil.WriteAtomic(path, data, 0600)
}
