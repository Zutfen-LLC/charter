//go:build unix

// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockStore takes the single-writer custody lock for one authority store.
// The lock is an exclusive non-blocking flock on <store>/ac.lock, held for
// the Server's lifetime. A second live instance refuses to start instead of
// serving stale in-memory state or accepting a conflicting append at its own
// independently computed slot. The OS releases the lock on process exit, so
// restart overlap is fail-closed: a live-but-unreachable predecessor keeps
// the lock and the replacement refuses.
func lockStore(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "ac.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("authority: store lock unavailable: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("authority: store is owned by another writer: %w", err)
	}
	return f, nil
}

func unlockStore(f *os.File) error {
	if f == nil {
		return nil
	}
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	cerr := f.Close()
	if err != nil {
		return err
	}
	return cerr
}
