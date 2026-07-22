package auth

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"cli-login-system/internal/models"
)

var ErrSessionExpired = errors.New("session has expired")
var ErrSessionNotFound = errors.New("session not found")

// CreateSession issues a new random session token for a user, valid
// for the configured session timeout.
func (s *Service) CreateSession(user *models.User) (*models.Session, error) {
	token, err := randomToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate session token: %w", err)
	}

	now := time.Now()
	expires := now.Add(s.Cfg.SessionTimeout)

	_, err = s.DB.Exec(
		`INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		token, user.ID, now, expires,
	)
	if err != nil {
		return nil, fmt.Errorf("insert session: %w", err)
	}

	return &models.Session{
		Token:     token,
		UserID:    user.ID,
		Username:  user.Username,
		CreatedAt: now,
		ExpiresAt: expires,
	}, nil
}

// ValidateSession looks up a session token and ensures it has not
// expired. Expired sessions are cleaned up lazily on lookup.
func (s *Service) ValidateSession(token string) (*models.Session, error) {
	row := s.DB.QueryRow(
		`SELECT token, user_id, created_at, expires_at FROM sessions WHERE token = ?`, token,
	)

	var sess models.Session
	err := row.Scan(&sess.Token, &sess.UserID, &sess.CreatedAt, &sess.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scan session: %w", err)
	}

	if sess.IsExpired() {
		_ = s.EndSession(token)
		return nil, ErrSessionExpired
	}
	return &sess, nil
}

// EndSession deletes a session, effectively logging the user out.
func (s *Service) EndSession(token string) error {
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE token = ?`, token)
	if err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

func randomToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
