package s3transport

import (
	"errors"

	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// Refusal is a backend refusal that keeps the HTTP status and the S3 service
// error code the backend actually returned, so receipts can record the raw
// reason instead of a reinterpreted sentinel. errors.Is/As still see the
// wrapped *Error sentinel.
//
// SeaweedFS answers object-lock refusals, bypass-governance attempts and
// permission denials with the same 403 AccessDenied; the code alone therefore
// never proves WHY an operation was refused. Callers prove the reason with
// differential controls under the same credential (protected version refused
// and intact, eligible version deleted) and record RefusalDetail alongside.
type Refusal struct {
	Err    *Error
	Status int
	Code   string
}

func (r *Refusal) Error() string { return r.Err.Error() }
func (r *Refusal) Unwrap() error { return r.Err }

// RefusalDetail reports the recorded HTTP status and S3 service code when err
// is (or wraps) a backend refusal.
func RefusalDetail(err error) (status int, code string, ok bool) {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Status, r.Code, true
	}
	return 0, "", false
}

// refusal classifies a non-2xx response as the given sentinel while keeping
// the raw status and service code.
func refusal(kind *Error, err error) error {
	r := &Refusal{Err: kind}
	if code, ok := apiErrorCode(err); ok {
		r.Code = code
	}
	var re *smithyhttp.ResponseError
	if errors.As(err, &re) && re.HTTPResponse() != nil {
		r.Status = re.HTTPResponse().StatusCode
	}
	return r
}
