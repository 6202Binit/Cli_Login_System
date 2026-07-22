// Package auth implements user registration, password authentication,
// account lockout, and TOTP-based two-factor authentication.
package auth

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"

	"golang.org/x/crypto/bcrypt"

	"cli-login-system/internal/config"
	"cli-login-system/internal/models"
)

var (
	ErrUserExists         = errors.New("username already exists")
	ErrInvalidUsername    = errors.New("username must be 3-32 characters (letters, digits, underscore)")
	ErrWeakPassword       = errors.New("password must be at least 8 characters")
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrAccountLocked      = errors.New("account is locked due to too many failed attempts")
	ErrTOTPRequired       = errors.New("totp code required")
	ErrInvalidTOTP        = errors.New("invalid TOTP code")
	ErrUserNotFound       = errors.New("user not found")
	ErrTOTPAlreadyOn      = errors.New("2FA is already enabled")
	ErrTOTPAlreadyOff     = errors.New("2FA is already disabled")
)

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9_]{3,32}$`)

// Service bundles the database handle and configuration needed to
// perform authentication operations.
type Service struct {
	DB  *sql.DB
	Cfg *config.Config
}

func New(dbConn *sql.DB, cfg *config.Config) *Service {
	return &Service{DB: dbConn, Cfg: cfg}
}

// Register creates a new user with a bcrypt-hashed password.
func (s *Service) Register(username, password string) error {
	if !usernameRe.MatchString(username) {
		return ErrInvalidUsername
	}
	if len(password) < 8 {
		return ErrWeakPassword
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	_, err = s.DB.Exec(
		`INSERT INTO users (username, password_hash) VALUES (?, ?)`,
		username, string(hash),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return ErrUserExists
		}
		return fmt.Errorf("insert user: %w", err)
	}
	return nil
}

// GetByUsername fetches a user by username.
func (s *Service) GetByUsername(username string) (*models.User, error) {
	row := s.DB.QueryRow(
		`SELECT id, username, password_hash, totp_secret, totp_enabled,
		        created_at, last_login_at, failed_attempts, locked_until
		 FROM users WHERE username = ?`, username,
	)
	return scanUser(row)
}

func scanUser(row *sql.Row) (*models.User, error) {
	var u models.User
	var totpEnabled int
	var lastLogin, lockedUntil sql.NullTime

	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.TOTPSecret,
		&totpEnabled, &u.CreatedAt, &lastLogin, &u.FailedAttempts, &lockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scan user: %w", err)
	}
	u.TOTPEnabled = totpEnabled == 1
	if lastLogin.Valid {
		t := lastLogin.Time
		u.LastLoginAt = &t
	}
	if lockedUntil.Valid {
		t := lockedUntil.Time
		u.LockedUntil = &t
	}
	return &u, nil
}

// Authenticate validates a username/password (and TOTP code, if 2FA is
// enabled), enforcing account lockout after repeated failures.
//
// totpCode should be an empty string if the caller has not yet been
// prompted for one; Authenticate returns ErrTOTPRequired in that case
// so the CLI can prompt and retry.
func (s *Service) Authenticate(username, password, totpCode string) (*models.User, error) {
	user, err := s.GetByUsername(username)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			// Do not reveal whether the username exists.
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	if user.IsLocked() {
		return nil, ErrAccountLocked
	}

	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)) != nil {
		s.registerFailedAttempt(user)
		return nil, ErrInvalidCredentials
	}

	if user.TOTPEnabled {
		if totpCode == "" {
			return nil, ErrTOTPRequired
		}
		if !ValidateTOTP(user.TOTPSecret, totpCode) {
			s.registerFailedAttempt(user)
			return nil, ErrInvalidTOTP
		}
	}

	if err := s.onSuccessfulLogin(user); err != nil {
		return nil, err
	}
	return user, nil
}

// registerFailedAttempt increments the failure counter and locks the
// account once the configured threshold is reached. Errors are
// intentionally swallowed here (best-effort bookkeeping) so that a
// transient DB hiccup never masks the real authentication error.
func (s *Service) registerFailedAttempt(user *models.User) {
	attempts := user.FailedAttempts + 1

	if attempts >= s.Cfg.MaxFailedAttempts {
		lockUntil := time.Now().Add(s.Cfg.LockoutDuration)
		_, _ = s.DB.Exec(
			`UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?`,
			attempts, lockUntil, user.ID,
		)
		return
	}

	_, _ = s.DB.Exec(
		`UPDATE users SET failed_attempts = ? WHERE id = ?`,
		attempts, user.ID,
	)
}

// onSuccessfulLogin resets the failure counter/lockout and stamps
// last_login_at.
func (s *Service) onSuccessfulLogin(user *models.User) error {
	_, err := s.DB.Exec(
		`UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?`,
		time.Now(), user.ID,
	)
	if err != nil {
		return fmt.Errorf("update login state: %w", err)
	}
	return nil
}

func isUniqueConstraintErr(err error) bool {
	return err != nil && (containsAny(err.Error(), "UNIQUE constraint failed"))
}

func containsAny(s, substr string) bool {
	return len(s) >= len(substr) && (func() bool {
		for i := 0; i+len(substr) <= len(s); i++ {
			if s[i:i+len(substr)] == substr {
				return true
			}
		}
		return false
	})()
}
