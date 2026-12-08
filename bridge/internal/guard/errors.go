package guard

import "errors"

// Rejection is a structured machine-readable denial reason shared across Python and Go.
type Rejection struct {
	Code   string
	Detail string
}

func (r *Rejection) Error() string {
	if r.Detail == "" {
		return r.Code
	}
	return r.Code + ": " + r.Detail
}

func reject(code, detail string) *Rejection {
	return &Rejection{Code: code, Detail: detail}
}

// RejectCode extracts the canonical rejection code or "ok" when err is nil.
func RejectCode(err error) string {
	if err == nil {
		return "ok"
	}
	var r *Rejection
	if errors.As(err, &r) {
		return r.Code
	}
	return "internal"
}
