package webbotauth

import (
	"errors"
	"fmt"
	"time"
)

// What happens to a signature covering content-digest when the WAF does not
// have the whole body as received.
const (
	UnavailableBodyInvalid     = "invalid"
	UnavailableBodyUnsupported = "unsupported"
	UnavailableBodyIgnore      = "ignore"
)

const (
	DefaultMaxLifetime     = 24 * time.Hour
	DefaultClockSkew       = 60 * time.Second
	DefaultMaxSignatures   = 3
	DefaultUnavailableBody = UnavailableBodyInvalid
)

// Config is the web_bot_auth block of an appsec-config. Fields are pointers so
// several appsec-configs can each set some of them (see MergeFrom).
type Config struct {
	MaxLifetime *time.Duration `yaml:"max_lifetime"`
	ClockSkew   *time.Duration `yaml:"clock_skew"`
	// Not documented: neither the draft nor RFC 9421 sets a cap, ours only
	// bounds the cost of requests stuffed with fake signatures.
	MaxSignatures   *int    `yaml:"max_signatures"`
	UnavailableBody *string `yaml:"unavailable_body"`
}

type Settings struct {
	MaxLifetime     time.Duration
	ClockSkew       time.Duration
	MaxSignatures   int
	UnavailableBody string
}

func (c *Config) MergeFrom(other *Config) {
	if other.MaxLifetime != nil {
		c.MaxLifetime = other.MaxLifetime
	}

	if other.ClockSkew != nil {
		c.ClockSkew = other.ClockSkew
	}

	if other.MaxSignatures != nil {
		c.MaxSignatures = other.MaxSignatures
	}

	if other.UnavailableBody != nil {
		c.UnavailableBody = other.UnavailableBody
	}
}

func (c *Config) Settings() (Settings, error) {
	s := Settings{
		MaxLifetime:     DefaultMaxLifetime,
		ClockSkew:       DefaultClockSkew,
		MaxSignatures:   DefaultMaxSignatures,
		UnavailableBody: DefaultUnavailableBody,
	}

	if c == nil {
		return s, nil
	}

	if c.MaxLifetime != nil {
		if *c.MaxLifetime <= 0 {
			return Settings{}, errors.New("web_bot_auth.max_lifetime must be positive")
		}

		s.MaxLifetime = *c.MaxLifetime
	}

	if c.ClockSkew != nil {
		if *c.ClockSkew < 0 {
			return Settings{}, errors.New("web_bot_auth.clock_skew must not be negative")
		}

		s.ClockSkew = *c.ClockSkew
	}

	if c.MaxSignatures != nil {
		if *c.MaxSignatures < 1 {
			return Settings{}, errors.New("web_bot_auth.max_signatures must be at least 1")
		}

		s.MaxSignatures = *c.MaxSignatures
	}

	if c.UnavailableBody != nil {
		switch *c.UnavailableBody {
		case UnavailableBodyInvalid, UnavailableBodyUnsupported, UnavailableBodyIgnore:
			s.UnavailableBody = *c.UnavailableBody
		default:
			return Settings{}, fmt.Errorf("web_bot_auth.unavailable_body: %q is not one of %s, %s, %s",
				*c.UnavailableBody, UnavailableBodyInvalid, UnavailableBodyUnsupported, UnavailableBodyIgnore)
		}
	}

	return s, nil
}
