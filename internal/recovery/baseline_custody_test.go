//go:build linux

package recovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestBaselineCustodyFreshRepeatConflict(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("synthetic binding"))
	original := []byte("inert fixture")
	store := baselineCustody{root: root}
	if err := store.put(key, original); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries: %v %v", entries, err)
	}
	path := filepath.Join(root, entries[0].Name())
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.Mode().Perm() != 0600 {
		t.Fatal("unsafe file mode")
	}
	fresh := baselineCustody{root: root}
	got, err := fresh.read(key)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("fresh read failed: %v", err)
	}
	if err := fresh.put(key, original); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("repeat replaced file")
	}
	if err := fresh.put(key, []byte("conflict")); err == nil {
		t.Fatal("conflict accepted")
	}
	last, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(last, original) {
		t.Fatal("original changed")
	}
}

func TestBaselineCustodyRefusals(t *testing.T) {
	key := sha256.Sum256([]byte("binding"))
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	s := baselineCustody{root: root}
	if _, err := s.read(key); err == nil {
		t.Fatal("missing accepted")
	}
	if err := s.put(key, make([]byte, baselineCustodyMaxBytes+1)); err == nil {
		t.Fatal("oversize accepted")
	}
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	if err := s.put(key, []byte("x")); err == nil {
		t.Fatal("unsafe root accepted")
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.put(key, []byte("x")); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(root)
	path := filepath.Join(root, entries[0].Name())
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.read(key); err == nil {
		t.Fatal("unsafe file accepted")
	}
	if err := s.put(key, []byte("x")); err == nil {
		t.Fatal("unsafe duplicate accepted")
	}
}

func TestBaselineCustodyUnsafeEntries(t *testing.T) {
	key := sha256.Sum256([]byte("other binding"))
	name := hex.EncodeToString(key[:])
	for _, kind := range []string{"symlink", "directory", "fifo", "hardlink", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, name)
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink("absent-fixture", path)
			case "directory":
				err = os.Mkdir(path, 0700)
			case "fifo":
				err = syscall.Mkfifo(path, 0600)
			case "hardlink":
				other := filepath.Join(root, "other")
				if err = os.WriteFile(other, []byte("inert"), 0600); err == nil {
					err = os.Link(other, path)
				}
			case "oversize":
				var f *os.File
				f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if err == nil {
					err = f.Truncate(baselineCustodyMaxBytes + 1)
					if e := f.Close(); err == nil {
						err = e
					}
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			s := baselineCustody{root: root}
			if _, err := s.read(key); err == nil {
				t.Fatal("unsafe read accepted")
			}
			err = s.put(key, []byte("inert"))
			if err == nil {
				t.Fatal("unsafe write accepted")
			}
			if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), name) {
				t.Fatal("error disclosed path or binding")
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("entry replaced")
			}
		})
	}
}

func TestBaselineCustodyMissingAndRedirectedRoot(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("root binding"))
	missing := filepath.Join(parent, "missing")
	if err := (baselineCustody{root: missing}).put(key, []byte("inert")); err == nil {
		t.Fatal("missing root accepted")
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatal("missing root created")
	}
	real := filepath.Join(parent, "real")
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := (baselineCustody{root: link}).put(key, []byte("inert")); err == nil {
		t.Fatal("redirected root accepted")
	}
	entries, err := os.ReadDir(real)
	if err != nil || len(entries) != 0 {
		t.Fatal("redirect target changed")
	}
}
