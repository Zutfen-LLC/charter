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

type baselineCustody struct{ root string }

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
		syscall.Close(fd)
		if e != nil {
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
func custodyReadAt(dir int, name string, durable bool) ([]byte, error) {
	fd, err := syscall.Openat(dir, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errBaselineCustody
	}
	f := os.NewFile(uintptr(fd), "private-baseline")
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&(syscall.S_IFMT|07777) != syscall.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size < 0 || st.Size > baselineCustodyMaxBytes {
		return nil, errBaselineCustody
	}
	if durable && (f.Sync() != nil || syscall.Fsync(dir) != nil) {
		return nil, errBaselineCustody
	}
	b, e := io.ReadAll(io.LimitReader(f, baselineCustodyMaxBytes+1))
	var after syscall.Stat_t
	if e != nil || len(b) > baselineCustodyMaxBytes || int64(len(b)) != st.Size || syscall.Fstat(fd, &after) != nil || after.Dev != st.Dev || after.Ino != st.Ino || after.Mode != st.Mode || after.Uid != st.Uid || after.Nlink != st.Nlink || after.Size != st.Size || after.Mtim != st.Mtim || after.Ctim != st.Ctim {
		return nil, errBaselineCustody
	}
	return b, nil
}

func (s baselineCustody) read(binding [32]byte) ([]byte, error) {
	dir, err := s.rootFD()
	if err != nil {
		return nil, errBaselineCustody
	}
	defer syscall.Close(dir)
	return custodyReadAt(dir, custodyName(binding), false)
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

func (s baselineCustody) put(binding [32]byte, data []byte) error {
	if len(data) > baselineCustodyMaxBytes {
		return errBaselineCustody
	}
	dir, err := s.rootFD()
	if err != nil {
		return errBaselineCustody
	}
	defer syscall.Close(dir)
	name := custodyName(binding)
	// A matching existing file is accepted only after durability and readback.
	if old, e := custodyReadAt(dir, name, true); e == nil {
		if bytes.Equal(old, data) {
			return nil
		}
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
	defer syscall.Unlinkat(dir, tmp)
	n, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || n != len(data) || syncErr != nil || closeErr != nil || syscall.Fsync(dir) != nil {
		return errBaselineCustody
	}
	if err = custodyLinkAt(dir, tmp, name); err != nil {
		if err == syscall.EEXIST {
			old, e := custodyReadAt(dir, name, true)
			if e == nil && bytes.Equal(old, data) {
				return nil
			}
		}
		return errBaselineCustody
	}
	if syscall.Unlinkat(dir, tmp) != nil || syscall.Fsync(dir) != nil {
		return errBaselineCustody
	}
	got, err := custodyReadAt(dir, name, true)
	if err != nil || !bytes.Equal(got, data) {
		return errBaselineCustody
	}
	return nil
}
