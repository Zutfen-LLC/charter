//go:build linux

package recovery

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// This is a byte store, not a source of recovery authority. The caller must
// independently authenticate all content before making any recovery decision.
const baselineCustodyMaxBytes = 64 << 20

var errBaselineCustody = errors.New("private baseline custody unavailable")

// Hooks are instance-local and nil in ordinary use. Close hooks run only after
// the real close; they never own or re-close a descriptor.
type custodyHooks struct {
	beforeLink  func()
	afterLink   func(error)
	beforeRead  func() error
	unlink      func(int, string) error
	cleanupSync func(int) error
	afterClose  func(string) error
}
type baselineCustody struct {
	root  string
	hooks *custodyHooks
}

var errCustodyMissing = errors.New("missing private baseline")

func (s baselineCustody) closeFD(fd int, label string) error {
	e := syscall.Close(fd)
	if s.hooks != nil && s.hooks.afterClose != nil {
		if h := s.hooks.afterClose(label); e == nil {
			e = h
		}
	}
	return e
}
func (s baselineCustody) closeFile(f *os.File, label string) error {
	e := f.Close()
	if s.hooks != nil && s.hooks.afterClose != nil {
		if h := s.hooks.afterClose(label); e == nil {
			e = h
		}
	}
	return e
}
func (s baselineCustody) unlink(dir int, name string) error {
	if s.hooks != nil && s.hooks.unlink != nil {
		return s.hooks.unlink(dir, name)
	}
	return syscall.Unlinkat(dir, name)
}
func (s baselineCustody) cleanupSync(dir int) error {
	if s.hooks != nil && s.hooks.cleanupSync != nil {
		return s.hooks.cleanupSync(dir)
	}
	return syscall.Fsync(dir)
}

// rootFD walks without following symlinks. The configured root must already
// exist and belong to this effective user; it is never created or widened.
func (s baselineCustody) rootFD() (int, error) {
	if !filepath.IsAbs(s.root) || filepath.Clean(s.root) != s.root || s.root == "/" {
		return -1, errBaselineCustody
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, errBaselineCustody
	}
	for _, component := range strings.Split(strings.TrimPrefix(s.root, "/"), "/") {
		next, e := syscall.Openat(fd, component, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		closeErr := s.closeFD(fd, "root-walk")
		if e != nil || closeErr != nil {
			if e == nil {
				_ = s.closeFD(next, "root-walk")
			}
			return -1, errBaselineCustody
		}
		fd = next
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&(syscall.S_IFMT|07777) != syscall.S_IFDIR|0700 || st.Uid != uint32(os.Geteuid()) {
		syscall.Close(fd)
		return -1, errBaselineCustody
	}
	return fd, nil
}

func custodyName(binding [32]byte) string { return hex.EncodeToString(binding[:]) }

// readAt always opens a fresh descriptor. Durability is requested for both
// the file and its directory before accepting a duplicate publication.
func (s baselineCustody) custodyReadAt(dir int, name string, durable bool) (out []byte, retErr error) {
	fd, err := syscall.Openat(dir, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if err == syscall.ENOENT {
			return nil, errCustodyMissing
		}
		return nil, errBaselineCustody
	}
	f := os.NewFile(uintptr(fd), "private-baseline")
	defer func() {
		if s.closeFile(f, "read-file") != nil {
			out = nil
			retErr = errBaselineCustody
		}
	}()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&(syscall.S_IFMT|07777) != syscall.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size < 0 || st.Size > baselineCustodyMaxBytes {
		return nil, errBaselineCustody
	}
	if durable && (f.Sync() != nil || syscall.Fsync(dir) != nil) {
		return nil, errBaselineCustody
	}
	if s.hooks != nil && s.hooks.beforeRead != nil && s.hooks.beforeRead() != nil {
		return nil, errBaselineCustody
	}
	b, e := io.ReadAll(io.LimitReader(f, baselineCustodyMaxBytes+1))
	var after syscall.Stat_t
	if e != nil || len(b) > baselineCustodyMaxBytes || int64(len(b)) != st.Size || syscall.Fstat(fd, &after) != nil || after.Dev != st.Dev || after.Ino != st.Ino || after.Mode != st.Mode || after.Uid != st.Uid || after.Nlink != st.Nlink || after.Size != st.Size || after.Mtim != st.Mtim || after.Ctim != st.Ctim {
		return nil, errBaselineCustody
	}
	return b, nil
}

func (s baselineCustody) read(binding [32]byte) (out []byte, retErr error) {
	dir, err := s.rootFD()
	if err != nil {
		return nil, errBaselineCustody
	}
	defer func() {
		if s.closeFD(dir, "directory") != nil {
			out = nil
			retErr = errBaselineCustody
		}
	}()
	out, retErr = s.custodyReadAt(dir, custodyName(binding), false)
	if retErr != nil {
		return nil, errBaselineCustody
	}
	return out, nil
}

// linkat creates the final name atomically and refuses an existing entry.
func custodyLinkAt(dir int, old, new string) error {
	a, e := syscall.BytePtrFromString(old)
	if e != nil {
		return e
	}
	b, e := syscall.BytePtrFromString(new)
	if e != nil {
		return e
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_LINKAT, uintptr(dir), uintptr(unsafe.Pointer(a)), uintptr(dir), uintptr(unsafe.Pointer(b)), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// On error, owned pending and/or final names may remain. Cleanup is best
// effort, never sweeps other writers, and does not certify durable removal.
// Plain readback proves neither durability nor recovery authority.
func (s baselineCustody) put(binding [32]byte, data []byte) (retErr error) {
	if len(data) > baselineCustodyMaxBytes {
		return errBaselineCustody
	}
	dir, err := s.rootFD()
	if err != nil {
		return errBaselineCustody
	}
	defer func() {
		if s.closeFD(dir, "directory") != nil {
			retErr = errBaselineCustody
		}
	}()
	name := custodyName(binding)
	// A matching existing file is accepted only after durability and readback.
	if old, e := s.custodyReadAt(dir, name, true); e == nil {
		if bytes.Equal(old, data) {
			return nil
		}
		return errBaselineCustody
	} else if e != errCustodyMissing {
		return errBaselineCustody
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return errBaselineCustody
	}
	tmp := ".pending-" + hex.EncodeToString(nonce[:])
	fd, err := syscall.Openat(dir, tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return errBaselineCustody
	}
	f := os.NewFile(uintptr(fd), "private-baseline-pending")
	owned := true
	defer func() {
		if owned {
			_ = s.unlink(dir, tmp)
		}
	}()
	n, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := s.closeFile(f, "pending-file")
	if writeErr != nil || n != len(data) || syncErr != nil || closeErr != nil || syscall.Fsync(dir) != nil {
		return errBaselineCustody
	}
	if s.hooks != nil && s.hooks.beforeLink != nil {
		s.hooks.beforeLink()
	}
	err = custodyLinkAt(dir, tmp, name)
	if s.hooks != nil && s.hooks.afterLink != nil {
		s.hooks.afterLink(err)
	}
	if err != nil {
		if err == syscall.EEXIST {
			old, e := s.custodyReadAt(dir, name, true)
			if e == nil && bytes.Equal(old, data) {
				if s.unlink(dir, tmp) != nil {
					return errBaselineCustody
				}
				owned = false
				if s.cleanupSync(dir) != nil {
					return errBaselineCustody
				}
				return nil
			}
		}
		return errBaselineCustody
	}
	if s.unlink(dir, tmp) != nil {
		return errBaselineCustody
	}
	owned = false
	if s.cleanupSync(dir) != nil {
		return errBaselineCustody
	}
	got, err := s.custodyReadAt(dir, name, true)
	if err != nil || !bytes.Equal(got, data) {
		return errBaselineCustody
	}
	return nil
}
