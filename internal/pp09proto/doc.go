//go:build pp09proto

// Package pp09proto is the PP09 bounded decision-scoped architecture
// prototype. It demonstrates, against real PostgreSQL, the pinned native
// SeaweedFS backend, an independently durable continuity journal and a
// synthetic recording effect receiver, the contracts frozen in
// docs/pp09-prototype/matrix.md.
//
// It is NOT production code: no v1 behavior, key, fence, protection interval
// or lifecycle changes; no v1 migration; no Stage A/B qualification. It runs
// only under the disposable runner in scripts/pp09-prototype with the
// pinned native binary and a disposable PostgreSQL instance, and refuses to
// run otherwise.
package pp09proto
