//go:build unix

// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"errors"
	"testing"
)

// TestACStoreSingleWriter pins E-h: one live writer per store. A second
// NewServer on the same store must refuse while the first holds custody; the
// OS lock is released on Close, so a restart after the predecessor exits
// succeeds.
func TestACStoreSingleWriter(t *testing.T) {
	dir := t.TempDir()
	op, err := GenerateOperatorKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Provision(dir, "single-writer", op.Public); err != nil {
		t.Fatal(err)
	}
	first, err := NewServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(dir); err == nil {
		_ = first.Close()
		t.Fatal("second live writer acquired the store")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := NewServer(dir)
	if err != nil {
		t.Fatalf("restart after Close: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("double Close: %v", err)
	}
}

// TestACCloseRefusesQueuedAppend pins the queued-call schedule behind V7-2:
// a request parked before mutex acquisition must observe retirement when it
// finally acquires the mutex, not execute against the released store.
func TestACCloseRefusesQueuedAppend(t *testing.T) {
	dir := t.TempDir()
	srv, _, _, _, _ := startAC(t, dir)
	entered := make(chan struct{})
	release := make(chan struct{})
	srv.testBeforeLock = func() {
		close(entered)
		<-release
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := srv.Append(&AppendRequest{})
		done <- err
	}()
	<-entered
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	close(release)
	err := <-done
	var api *APIError
	if !errors.As(err, &api) || api.Code != "unavailable" {
		t.Fatalf("queued append after retirement: %v", err)
	}
	next, err := NewServer(dir)
	if err != nil {
		t.Fatalf("replacement writer: %v", err)
	}
	_ = next.Close()
}

// TestACCloseRetiresWriter pins E-i: Close retires the instance before the
// custody lock is released. A direct method reference left over from the old
// instance cannot append or read after retirement, while the replacement
// writer can start.
func TestACCloseRetiresWriter(t *testing.T) {
	dir := t.TempDir()
	srv, _, _, _, _ := startAC(t, dir)
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	var api *APIError
	if _, err := srv.Head(&HeadRequest{}); !errors.As(err, &api) || api.Code != "unavailable" {
		t.Fatalf("retired Head: %v", err)
	}
	if _, _, err := srv.Append(&AppendRequest{}); !errors.As(err, &api) || api.Code != "unavailable" {
		t.Fatalf("retired Append: %v", err)
	}
	if _, err := srv.Records(&ChainRequest{}); !errors.As(err, &api) || api.Code != "unavailable" {
		t.Fatalf("retired Records: %v", err)
	}
	next, err := NewServer(dir)
	if err != nil {
		t.Fatalf("replacement writer: %v", err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
}
