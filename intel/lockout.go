package intel

import "time"

// LockoutPolicy is the account-lockout policy a password spray must respect.
// It is deliberately conservative: the sprayer refuses to send more attempts
// than MaxAttempts within Window, and waits LockoutDuration after a lockout
// signal before trying the next account.
type LockoutPolicy struct {
	MaxAttempts     int           `json:"max_attempts"`
	Window          time.Duration `json:"window"`
	LockoutDuration time.Duration `json:"lockout_duration"`
}

// DefaultLockoutPolicy is used when the engagement has no explicit policy. It
// assumes five attempts per thirty minutes and a thirty-minute lockout, which
// is the common default of enterprise identity providers.
func DefaultLockoutPolicy() LockoutPolicy {
	return LockoutPolicy{MaxAttempts: 5, Window: 30 * time.Minute, LockoutDuration: 30 * time.Minute}
}
