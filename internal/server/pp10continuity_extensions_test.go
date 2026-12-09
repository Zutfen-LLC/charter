//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import "testing"

// Extension rows share the controller-provisioned rig and are run serially.
// Each row owns its assertions; registration is not qualification evidence.
var pp10DrillExtensions []struct {
	id string
	fn func(*testing.T, *drillRig) string
}
