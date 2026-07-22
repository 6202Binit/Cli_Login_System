package models

import "time"

// User represents an application account persisted in SQLite.
type User struct {
	ID              int64
	Username        string
	PasswordHash    string
	TOTPSecret      string // empty if 2FA disabled
	TOTPEnabled     bool
	CreatedAt       time.Time
	LastLoginAt     *time.Time
	FailedAttempts  int
	LockedUntil     *time.Time
}

// IsLocked reports whether the account is currently under a lockout
// window caused by too many failed login attempts.
func (u *User) IsLocked() bool {
	return u.LockedUntil != nil && time.Now().Before(*u.LockedUntil)
}

// Session represents an authenticated CLI session with a configurable
// expiration time.
type Session struct {
	Token     string
	UserID    int64
	Username  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// IsExpired reports whether the session's timeout has elapsed.
func (s *Session) IsExpired() bool {
	return time.Now().After(s.ExpiresAt)
}
