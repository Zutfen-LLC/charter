// SPDX-License-Identifier: Apache-2.0

package authority

import "errors"

// IsAmbiguousAppendError reports whether an Append outcome leaves the
// request's execution state unknown. The server's Append is atomic under the
// server mutex and writes nothing on refusal, so a typed APIError
// (unauthorized, forbidden, cas_stale or illegal) is a synchronous,
// definitive refusal: the server will never execute those request bytes.
// Everything else is ambiguous — transport failures (client timeout,
// connection loss, caller cancellation), "unavailable" (a persistence
// failure with unknown durable outcome) and untyped HTTP statuses. An
// ambiguous outcome must be resolved positively (terminal execution
// observed on the chain, or irrevocable nonexecution established) before
// any serialization boundary is released or a refusal is reported.
func IsAmbiguousAppendError(err error) bool {
	if err == nil {
		return false
	}
	var api *APIError
	if errors.As(err, &api) {
		switch api.Code {
		case "unauthorized", "forbidden", "cas_stale", "illegal":
			return false
		}
	}
	return true
}
