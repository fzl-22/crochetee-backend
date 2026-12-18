package usecase

import (
	"sync"
	"time"
)

const (
	DefaultMaxFailedLoginAttempts = 5
	DefaultLoginLockoutWindow     = 15 * time.Minute
	DefaultLoginLockoutDuration   = 15 * time.Minute
)

type loginAttemptState struct {
	failures    int
	windowStart time.Time
	lockedUntil time.Time
}

// loginAttemptGuard enforces per-account failed login throttling across IPs.
type loginAttemptGuard struct {
	mu          sync.Mutex
	attempts    map[string]*loginAttemptState
	maxFailures int
	window      time.Duration
	lockout     time.Duration
	now         func() time.Time
}

func newLoginAttemptGuard(maxFailures int, window, lockout time.Duration, nowFn func() time.Time) *loginAttemptGuard {
	if maxFailures <= 0 {
		maxFailures = DefaultMaxFailedLoginAttempts
	}
	if window <= 0 {
		window = DefaultLoginLockoutWindow
	}
	if lockout <= 0 {
		lockout = DefaultLoginLockoutDuration
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &loginAttemptGuard{
		attempts:    make(map[string]*loginAttemptState),
		maxFailures: maxFailures,
		window:      window,
		lockout:     lockout,
		now:         nowFn,
	}
}

// IsLocked reports whether any of the provided account keys is currently locked out.
func (g *loginAttemptGuard) IsLocked(keys ...string) bool {
	if g == nil {
		return false
	}
	now := g.now().UTC()

	g.mu.Lock()
	defer g.mu.Unlock()

	for _, key := range keys {
		if key == "" {
			continue
		}
		st, ok := g.attempts[key]
		if !ok {
			continue
		}
		if st.lockedUntil.After(now) {
			return true
		}
	}
	return false
}

// RecordFailure increments failure counters for all keys and returns true if locked out.
func (g *loginAttemptGuard) RecordFailure(keys ...string) bool {
	if g == nil {
		return false
	}
	now := g.now().UTC()

	g.mu.Lock()
	defer g.mu.Unlock()

	if len(g.attempts) > 4096 {
		for k, st := range g.attempts {
			if !st.lockedUntil.After(now) && now.Sub(st.windowStart) >= g.window {
				delete(g.attempts, k)
			}
		}
	}

	seen := make(map[string]struct{}, len(keys))
	locked := false
	for _, key := range keys {
		if key == "" {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		st, ok := g.attempts[key]
		if !ok || (!st.lockedUntil.After(now) && now.Sub(st.windowStart) >= g.window) {
			st = &loginAttemptState{
				failures:    0,
				windowStart: now,
			}
			g.attempts[key] = st
		}
		if st.lockedUntil.After(now) {
			locked = true
			continue
		}
		st.failures++
		if st.failures >= g.maxFailures {
			st.lockedUntil = now.Add(g.lockout)
			locked = true
		}
	}
	return locked
}

// Reset clears failure counters for the supplied account keys upon successful login.
func (g *loginAttemptGuard) Reset(keys ...string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	for _, key := range keys {
		if key != "" {
			delete(g.attempts, key)
		}
	}
}
