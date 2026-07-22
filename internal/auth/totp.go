package auth

import (
	"fmt"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"cli-login-system/internal/models"
)

// GenerateTOTPSecret creates a new Google-Authenticator-compatible
// secret and provisioning URI for the given user, without persisting
// it yet. The caller must confirm the code (via ConfirmEnable2FA)
// before the secret is stored, to make sure the user's authenticator
// app is actually set up correctly.
func (s *Service) GenerateTOTPSecret(username string) (secret string, otpauthURL string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      s.Cfg.Issuer,
		AccountName: username,
	})
	if err != nil {
		return "", "", fmt.Errorf("generate totp key: %w", err)
	}
	return key.Secret(), key.URL(), nil
}

// ConfirmEnable2FA verifies a code against a freshly generated secret
// and, if valid, persists it as the user's active TOTP secret.
func (s *Service) ConfirmEnable2FA(userID int64, secret, code string) error {
	if !ValidateTOTP(secret, code) {
		return ErrInvalidTOTP
	}
	_, err := s.DB.Exec(
		`UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?`,
		secret, userID,
	)
	if err != nil {
		return fmt.Errorf("enable 2fa: %w", err)
	}
	return nil
}

// Disable2FA turns off TOTP enforcement and clears the stored secret.
func (s *Service) Disable2FA(user *models.User) error {
	if !user.TOTPEnabled {
		return ErrTOTPAlreadyOff
	}
	_, err := s.DB.Exec(
		`UPDATE users SET totp_secret = '', totp_enabled = 0 WHERE id = ?`,
		user.ID,
	)
	if err != nil {
		return fmt.Errorf("disable 2fa: %w", err)
	}
	return nil
}

// ValidateTOTP checks a 6-digit code against the secret, allowing one
// time-step of clock skew in either direction.
func ValidateTOTP(secret, code string) bool {
	valid, _ := totp.ValidateCustom(code, secret, time.Now(), totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	return valid
}
