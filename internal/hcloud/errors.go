package hcloud

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// APIError is a non-2xx response. The body shape comes from the spec:
//
//	{"error": {"code": "invalid_input", "message": "...", "details": {...}}}
//
// It never contains request headers, so it cannot leak the token.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	Details    json.RawMessage
	Method     string
	Path       string
	// RateLimitReset is the RateLimit-Reset header (UNIX time) when present.
	RateLimitReset time.Time
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "hetzner api: %d", e.StatusCode)
	if e.Code != "" {
		fmt.Fprintf(&b, " %s", e.Code)
	}
	if e.Message != "" {
		fmt.Fprintf(&b, ": %s", e.Message)
	}
	if f := e.fieldMessages(); f != "" {
		fmt.Fprintf(&b, " (%s)", f)
	}
	if e.Method != "" {
		fmt.Fprintf(&b, " [%s %s]", e.Method, e.Path)
	}
	return b.String()
}

// fieldMessages renders invalid_input details:
// {"fields": [{"name": "broken_field", "messages": ["is too long"]}]}
func (e *APIError) fieldMessages() string {
	if len(e.Details) == 0 || string(e.Details) == "null" {
		return ""
	}
	var d struct {
		Fields []struct {
			Name     string   `json:"name"`
			Messages []string `json:"messages"`
		} `json:"fields"`
	}
	if json.Unmarshal(e.Details, &d) != nil {
		return ""
	}
	var parts []string
	for _, f := range d.Fields {
		if len(f.Messages) == 0 {
			parts = append(parts, f.Name)
			continue
		}
		parts = append(parts, f.Name+": "+strings.Join(f.Messages, ", "))
	}
	return strings.Join(parts, "; ")
}

// Hint returns a short suggestion for the next step, or "".
func (e *APIError) Hint() string {
	switch {
	case e.StatusCode == http.StatusUnauthorized:
		return "the API token was rejected; check it with 'hdnsctl auth status' and 'hdnsctl auth test'"
	case e.StatusCode == http.StatusForbidden && e.Code == "forbidden":
		return "the token lacks permission; DNS changes need a Read & Write token of the project that owns the zone"
	case e.StatusCode == http.StatusNotFound:
		return "check the zone name with 'hdnsctl zones list' and the record with 'hdnsctl records list <zone>'"
	case e.StatusCode == http.StatusLocked && e.Code == "protected":
		return "the resource is protected; see 'hdnsctl zones unprotect' or the RRSet protection"
	case e.StatusCode == http.StatusLocked:
		return "another action is running on this resource; retry in a few seconds"
	case e.StatusCode == http.StatusTooManyRequests:
		if !e.RateLimitReset.IsZero() {
			return "rate limit exceeded; the limit recovers fully at " + e.RateLimitReset.UTC().Format(time.RFC3339)
		}
		return "rate limit exceeded; wait and retry"
	case e.StatusCode == http.StatusUnprocessableEntity && e.Code == "incorrect_zone_mode":
		return "this operation only works on zones in primary mode"
	}
	return ""
}

// IsNotFound reports whether err is a 404 API error.
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.StatusCode == http.StatusNotFound
}

// HasStatus reports whether err is an API error with the given status.
func HasStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.StatusCode == status
}

// ReadOnlyError is returned when a mutating request is attempted on a
// read-only client (used for --dry-run and plan).
type ReadOnlyError struct {
	Method string
	Path   string
}

func (e *ReadOnlyError) Error() string {
	return fmt.Sprintf("refusing %s %s: client is read-only (dry-run)", e.Method, e.Path)
}

// ActionFailedError is returned when an action ends in status "error".
type ActionFailedError struct {
	ID      int64
	Command string
	Code    string
	Message string
}

func (e *ActionFailedError) Error() string {
	return fmt.Sprintf("action %d (%s) failed: %s: %s", e.ID, e.Command, e.Code, e.Message)
}

// ActionTimeoutError is returned when an action is still running after the
// wait timeout.
type ActionTimeoutError struct {
	ID      int64
	Command string
	Timeout time.Duration
}

func (e *ActionTimeoutError) Error() string {
	return fmt.Sprintf("action %d (%s) still running after %s; check it later with the Hetzner Console", e.ID, e.Command, e.Timeout)
}

// Hint extracts a hint from any error in the chain, or "".
func Hint(err error) string {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Hint()
	}
	var te *ActionTimeoutError
	if errors.As(err, &te) {
		return "increase --wait-timeout or check the action state later"
	}
	return ""
}
