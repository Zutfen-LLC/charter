//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLineageKeyD14CustodyRejectsLooseAndSymlinkFiles(t *testing.T) {
	dir := t.TempDir()
	key, err := GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}

	secure := filepath.Join(dir, "secure.key")
	if err := key.Save(secure); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(secure)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("saved key mode=%#o, want 0600", info.Mode().Perm())
	}
	loaded, err := LoadLineageKey(secure)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Digest() != key.Digest() {
		t.Fatal("secure key round-trip changed lineage identity")
	}

	loose := filepath.Join(dir, "loose.key")
	if err := key.Save(loose); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLineageKey(loose); err == nil {
		t.Fatal("loaded loose-mode lineage key")
	}
	if err := key.Save(loose); err == nil {
		t.Fatal("Save silently reused a loose-mode existing key")
	}

	target := filepath.Join(dir, "target.key")
	if err := key.Save(target); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "redirect.key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLineageKey(link); err == nil {
		t.Fatal("loaded a symlink-redirection lineage key")
	}
	if err := key.Save(link); err == nil {
		t.Fatal("Save followed a symlink-redirection lineage key")
	}
	got, err := LoadLineageKey(target)
	if err != nil {
		t.Fatal(err)
	}
	if got.Digest() != key.Digest() {
		t.Fatal("symlink attempt changed target key")
	}
}
