package webbotauth

import "time"

// Statuses are plain strings so rules compare them with literals.
const (
	StatusNone        = "none"
	StatusValid       = "valid"
	StatusInvalid     = "invalid"
	StatusUnsupported = "unsupported"
	StatusUnknownKey  = "unknown_key"
)

// Result is what rules read as web_bot_auth.
type Result struct {
	Status string
	Reason string
	// Names and Labels are sorted and deduplicated so RateLimit keys stay stable.
	Names      []string
	Labels     []string
	Signatures []SignatureResult
}

type SignatureResult struct {
	Label      string
	Status     string
	Reason     string
	KeyID      string
	Created    time.Time
	Expires    time.Time
	BodyBound  bool
	Components []string

	// Set only when Status is valid: a failed signature must not name an entry.
	Name            string
	Directory       string
	Labels          []string
	DirectorySigned bool
}

func NoneResult() *Result {
	return &Result{Status: StatusNone}
}
