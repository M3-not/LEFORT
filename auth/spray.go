package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intel"
)

// ErrLockoutRisk is returned when a spray would exceed the account-lockout
// policy read from intel/.
var ErrLockoutRisk = errors.New("auth: spray would exceed the lockout policy")

// AttemptFunc performs one login attempt. It returns true on success.
type AttemptFunc func(ctx context.Context, target, username, password string) (bool, error)

// Sprayer performs a password spray while respecting a lockout policy.
type Sprayer struct {
	Creds  *CredentialStore
	Policy intel.LockoutPolicy
	Try    AttemptFunc

	mu     sync.Mutex
	sent   int
	window time.Time
}

// NewSprayer builds a sprayer. A zero policy falls back to the intel default.
func NewSprayer(creds *CredentialStore, policy intel.LockoutPolicy, try AttemptFunc) *Sprayer {
	if policy.MaxAttempts <= 0 {
		policy = intel.DefaultLockoutPolicy()
	}
	return &Sprayer{Creds: creds, Policy: policy, Try: try}
}

// Spray tries each password against each user, stopping before the policy's
// attempt budget is exhausted. Successful credentials are stored.
func (s *Sprayer) Spray(ctx context.Context, target string, users, passwords []string) ([]Credential, error) {
	if s == nil || s.Try == nil {
		return nil, errors.New("auth: sprayer has no attempt function")
	}
	if target == "" || len(users) == 0 || len(passwords) == 0 {
		return nil, errors.New("auth: target, users and passwords are required")
	}
	var found []Credential
	for _, user := range users {
		for _, pass := range passwords {
			if err := s.reserve(); err != nil {
				return found, err
			}
			ok, err := s.Try(ctx, target, user, pass)
			if err != nil {
				return found, fmt.Errorf("auth: spray %s: %w", target, err)
			}
			if !ok {
				continue
			}
			c := Credential{Target: target, Username: user, Password: pass, Kind: "password", Source: "password_spray"}
			if s.Creds != nil {
				_ = s.Creds.Put(c)
			}
			found = append(found, c)
			break // one password per account per pass
		}
	}
	return found, nil
}

// reserve consumes one attempt from the current window.
func (s *Sprayer) reserve() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.window.IsZero() || now.Sub(s.window) >= s.Policy.Window {
		s.window = now
		s.sent = 0
	}
	if s.sent >= s.Policy.MaxAttempts {
		return ErrLockoutRisk
	}
	s.sent++
	return nil
}
