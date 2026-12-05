package config_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

// A ~/.ssh/config managed by stow, chezmoi or home-manager is a symlink into a
// dotfiles tree. Saving must update the file the link points to and keep the
// link, not replace it with a regular file that the dotfiles tree never sees.
func TestSave_WritesThroughSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra privileges on Windows")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)

	dotfiles := filepath.Join(t.TempDir(), "dotfiles")
	if err := os.MkdirAll(dotfiles, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dotfiles, "ssh_config")
	if err := os.WriteFile(target, []byte("Host a\n    User old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "config")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	c, err := config.ParseFile(link)
	if err != nil {
		t.Fatal(err)
	}
	setParam(&c.Blocks[0], "User", "new")
	c.Modified = true
	if err := config.Save(&c, filepath.Join(home, ".keyward", "backups", "config")); err != nil {
		t.Fatalf("Save: %v", err)
	}

	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("config is no longer a symlink after Save")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Host a\n    User new\n"; string(got) != want {
		t.Fatalf("link target = %q, want %q", got, want)
	}
	if leftovers, _ := filepath.Glob(filepath.Join(home, ".tmp-*")); len(leftovers) > 0 {
		t.Errorf("temp files left next to the link: %v", leftovers)
	}
}

// Edits that leave something other than the file's final empty token last (a
// block added to the end, the last block removed or moved) must not strip the
// trailing newline; a file that had none keeps having none.
func TestSerialize_TrailingNewlineAfterEdits(t *testing.T) {
	tests := []struct {
		name string
		in   string
		edit func(c *config.Config)
		want string
	}{
		{
			name: "add block",
			in:   "Host a\n    User x\n",
			edit: func(c *config.Config) { config.AddBlock(c, "b") },
			want: "Host a\n    User x\n\nHost b\n",
		},
		{
			name: "add block to empty file",
			in:   "",
			edit: func(c *config.Config) { config.AddBlock(c, "b") },
			want: "Host b\n",
		},
		{
			name: "move last block up",
			in:   "Host a\n    User x\nHost b\n    User y\n",
			edit: func(c *config.Config) { config.MoveBlock(c, 1, 0) },
			want: "Host b\n    User y\n\nHost a\n    User x\n",
		},
		{
			name: "remove last block",
			in:   "Host a\n    User x\nHost b\n    User y\n",
			edit: func(c *config.Config) { config.RemoveBlock(c, 1) },
			want: "Host a\n    User x\n",
		},
		{
			name: "crlf file",
			in:   "Host a\r\n    User x\r\n",
			edit: func(c *config.Config) { config.AddBlock(c, "b") },
			want: "Host a\r\n    User x\r\n\r\nHost b\r\n",
		},
		{
			name: "no trailing newline stays without one",
			in:   "Host a\n    User x",
			edit: func(c *config.Config) { config.AddBlock(c, "b") },
			want: "Host a\n    User x\nHost b",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := config.ParseBytes("cfg", []byte(tt.in))
			tt.edit(&c)
			if got := string(config.Serialize(&c)); got != tt.want {
				t.Errorf("Serialize = %q, want %q", got, tt.want)
			}
		})
	}
}

// Two saves within one second must leave two history copies; the second used to
// overwrite the first, losing the version before the first save.
func TestSave_SameSecondKeepsHistory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	path := filepath.Join(home, "config")
	if err := os.WriteFile(path, []byte("Host a\n    User v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"v2", "v3"} {
		setParam(&c.Blocks[0], "User", v)
		c.Modified = true
		if err := config.Save(&c, filepath.Join(home, ".keyward", "backups", "config")); err != nil {
			t.Fatalf("Save %s: %v", v, err)
		}
	}

	history, err := filepath.Glob(filepath.Join(home, ".keyward", "backups", "config", "config_*.bak"))
	if err != nil {
		t.Fatal(err)
	}
	var bodies []string
	for _, h := range history {
		b, err := os.ReadFile(h)
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, string(b))
	}
	if len(bodies) != 2 || !strings.Contains(bodies[0], "v1") || !strings.Contains(bodies[1], "v2") {
		t.Errorf("history copies = %q, want the v1 and v2 versions in order", bodies)
	}
}

// A config edited by another program while it is open in the editor must not be
// silently replaced by the stale in-memory copy.
func TestSave_RefusesFileChangedOnDisk(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	path := filepath.Join(home, "config")
	if err := os.WriteFile(path, []byte("Host a\n    User old\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := config.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Blocks[0].Tokens[1].Value = "mine"
	c.Blocks[0].Tokens[1].Raw = ""
	c.Modified = true

	external := "Host a\n    User old\nHost added-elsewhere\n"
	if err := os.WriteFile(path, []byte(external), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := config.Save(&c, filepath.Join(home, ".keyward", "backups", "config")); !errors.Is(err, config.ErrChangedOnDisk) {
		t.Fatalf("Save err = %v, want ErrChangedOnDisk", err)
	}
	if got, _ := os.ReadFile(path); string(got) != external {
		t.Fatalf("file was written despite the refusal: %q", got)
	}
	if !c.Modified {
		t.Error("Modified was cleared by a refused save")
	}

	if err := config.Overwrite(&c, filepath.Join(home, ".keyward", "backups", "config")); err != nil {
		t.Fatalf("Overwrite: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "Host a\n    User mine\n" {
		t.Fatalf("after Overwrite: %q", got)
	}
	if err := config.Save(&c, filepath.Join(home, ".keyward", "backups", "config")); err != nil {
		t.Fatalf("Save after Overwrite: %v", err)
	}
}

// History copies are named after the file they keep and pruned per file, so a
// second config file (an included one, later) cannot push out the copies of the
// first. The directory is the caller's: nothing is written under $HOME.
func TestSave_HistoryPerFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir, histDir := t.TempDir(), t.TempDir()

	// Copies of a file named config_work must not be counted as copies of config.
	for _, day := range []string{"01", "02", "03", "04", "05", "06"} {
		name := "config_work_2020-01-" + day + "_00-00-00.bak"
		if err := os.WriteFile(filepath.Join(histDir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	path := filepath.Join(sshDir, "config")
	if err := os.WriteFile(path, []byte("Host a\n    User v0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 7; i++ {
		setParam(&c.Blocks[0], "User", fmt.Sprintf("v%d", i))
		c.Modified = true
		if err := config.Save(&c, histDir); err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
	}

	own, _ := filepath.Glob(filepath.Join(histDir, "config_2*.bak"))
	other, _ := filepath.Glob(filepath.Join(histDir, "config_work_*.bak"))
	if len(own) != 5 {
		t.Errorf("history copies of config = %d, want 5", len(own))
	}
	if len(other) != 6 {
		t.Errorf("copies of config_work = %d, want all 6 kept", len(other))
	}
	if got, _ := os.ReadFile(path + ".bak"); !strings.Contains(string(got), "User v6") {
		t.Errorf("config.bak = %q, want the version before the last save", got)
	}
	if _, err := os.Stat(filepath.Join(home, ".keyward")); !os.IsNotExist(err) {
		t.Errorf("save wrote under $HOME/.keyward (stat err %v)", err)
	}
}

func TestSave_NeedsHistoryDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("Host a\n    User old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	setParam(&c.Blocks[0], "User", "new")
	if err := config.Save(&c, ""); !errors.Is(err, config.ErrNoHistoryDir) {
		t.Fatalf("Save = %v, want ErrNoHistoryDir", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "Host a\n    User old\n" {
		t.Errorf("file written without a history copy: %q", got)
	}
}
