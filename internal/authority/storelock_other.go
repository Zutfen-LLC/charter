//go:build !unix

// SPDX-License-Identifier: Apache-2.0
package authority

import "os"

// Non-unix builds retain the prior behavior; the qualified deployment target
// is Linux, where storelock_unix.go enforces single-writer custody.
func lockStore(string) (*os.File, error) { return nil, nil }

func unlockStore(*os.File) error { return nil }
