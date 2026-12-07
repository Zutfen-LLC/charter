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

// Both writers reach the real link boundary before the winner proceeds. The
// loser waits for complete winner finalization, then really observes EEXIST.
func TestBaselineCustodyConcurrentFinalization(t *testing.T) {
	for _, fault := range []string{"none", "unlink", "cleanup-sync"} {
		t.Run(fault, func(t *testing.T) {
			root := t.TempDir()
			if e := os.Chmod(root, 0700); e != nil {
				t.Fatal(e)
			}
			key := sha256.Sum256([]byte("race binding"))
			data := []byte("inert race")
			ready := make(chan struct{})
			winnerDone := make(chan struct{})
			result := make(chan error, 1)
			winner := baselineCustody{root: root, hooks: &custodyHooks{beforeLink: func() { close(ready); <-winnerDone }}}
			loserReady := make(chan struct{})
			releaseWinner := make(chan struct{})
			winner.hooks.beforeLink = func() { <-releaseWinner }
			loser := baselineCustody{root: root, hooks: &custodyHooks{beforeLink: func() { close(loserReady); <-winnerDone }}}
			reached := false
			eexist := false
			loser.hooks.afterLink = func(e error) { eexist = e == syscall.EEXIST }
			if fault == "unlink" {
				loser.hooks.unlink = func(dir int, name string) error { reached = true; return syscall.EIO }
			}
			if fault == "cleanup-sync" {
				loser.hooks.cleanupSync = func(dir int) error { reached = true; return syscall.EIO }
			}
			go func() { close(ready); result <- winner.put(key, data) }()
			<-ready
			// Wait until the winner has created its pending file by requiring the loser
			// to reach its own link barrier before releasing either publication.
			go func() { <-loserReady; close(releaseWinner) }()
			go func() {
				if e := <-result; e != nil {
					result <- e
				} else {
					result <- nil
				}
				close(winnerDone)
			}()
			err := loser.put(key, data)
			winErr := <-result
			if winErr != nil {
				t.Fatalf("winner: %v", winErr)
			}
			if !eexist {
				t.Fatal("real EEXIST not reached")
			}
			if fault == "none" && err != nil {
				t.Fatalf("repeat: %v", err)
			}
			if fault != "none" && (!reached || err != errBaselineCustody) {
				t.Fatalf("fault not propagated: reached=%v err=%v", reached, err)
			}
			if fault == "none" {
				entries, e := os.ReadDir(root)
				if e != nil || len(entries) != 1 || entries[0].Name() != custodyName(key) {
					t.Fatalf("entries: %v %v", entries, e)
				}
			}
		})
	}
}

func TestBaselineCustodyCloseFailures(t *testing.T) {
	for _, kind := range []string{"read-file", "root-walk", "directory"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			if e := os.Chmod(root, 0700); e != nil {
				t.Fatal(e)
			}
			key := sha256.Sum256([]byte("close binding"))
			plain := baselineCustody{root: root}
			if e := plain.put(key, []byte("inert")); e != nil {
				t.Fatal(e)
			}
			reached := false
			s := baselineCustody{root: root, hooks: &custodyHooks{afterClose: func(label string) error {
				if label == kind {
					reached = true
					return syscall.EIO
				}
				return nil
			}}}
			_, err := s.read(key)
			if !reached || err != errBaselineCustody {
				t.Fatalf("close failure not propagated: reached=%v err=%v", reached, err)
			}
		})
	}
}

func TestBaselineCustodyPutFinalizationFailures(t *testing.T) {
	for _, fault := range []string{"readback", "read-file", "directory", "pending-file"} {
		t.Run(fault, func(t *testing.T) {
			root := t.TempDir()
			if e := os.Chmod(root, 0700); e != nil {
				t.Fatal(e)
			}
			key := sha256.Sum256([]byte("put fault"))
			hits := 0
			hooks := &custodyHooks{}
			if fault == "readback" {
				hooks.beforeRead = func() error { hits++; return syscall.EIO }
			} else {
				hooks.afterClose = func(label string) error {
					if label == fault {
						hits++
						return syscall.EIO
					}
					return nil
				}
			}
			err := (baselineCustody{root: root, hooks: hooks}).put(key, []byte("inert"))
			if hits != 1 || err != errBaselineCustody {
				t.Fatalf("fault not propagated exactly once: hits=%d err=%v", hits, err)
			}
		})
	}
}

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
