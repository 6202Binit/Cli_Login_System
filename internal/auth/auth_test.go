package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"cli-login-system/internal/config"
	"cli-login-system/internal/db"
)

// newTestService spins up a fresh in-memory-like SQLite DB (a temp
// file, since the driver needs a real file for reliable locking
// semantics) and returns a ready-to-use auth.Service.
func newTestService(t *testing.T) *Service {
	t.Helper()
	path := t.TempDir() + "/test.db"

	conn, err := db.Open(path)
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	cfg := &config.Config{
		DBPath:            path,
		SessionTimeout:    2 * time.Second,
		MaxFailedAttempts: 3,
		LockoutDuration:   2 * time.Second,
		Issuer:            "TestIssuer",
	}
	return New(conn, cfg)
}

func TestRegisterAndAuthenticate(t *testing.T) {
	svc := newTestService(t)

	if err := svc.Register("alice", "SuperSecret1"); err != nil {
		t.Fatalf("register: %v", err)
	}

	// Duplicate registration must fail.
	if err := svc.Register("alice", "AnotherPass1"); !errors.Is(err, ErrUserExists) {
		t.Fatalf("expected ErrUserExists, got %v", err)
	}

	// Wrong password.
	if _, err := svc.Authenticate("alice", "wrong-password", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}

	// Correct password.
	user, err := svc.Authenticate("alice", "SuperSecret1", "")
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if user.Username != "alice" {
		t.Fatalf("expected username alice, got %s", user.Username)
	}
}

func TestRegisterValidation(t *testing.T) {
	svc := newTestService(t)

	if err := svc.Register("ab", "SuperSecret1"); !errors.Is(err, ErrInvalidUsername) {
		t.Fatalf("expected ErrInvalidUsername for short name, got %v", err)
	}
	if err := svc.Register("validname", "short"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword, got %v", err)
	}
}

func TestAccountLockout(t *testing.T) {
	svc := newTestService(t)
	if err := svc.Register("bob", "CorrectPass1"); err != nil {
		t.Fatalf("register: %v", err)
	}

	// MaxFailedAttempts is 3 in the test config.
	for i := 0; i < 3; i++ {
		if _, err := svc.Authenticate("bob", "wrong", ""); err == nil {
			t.Fatalf("expected failure on attempt %d", i+1)
		}
	}

	// Account should now be locked, even with the correct password.
	_, err := svc.Authenticate("bob", "CorrectPass1", "")
	if !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("expected ErrAccountLocked, got %v", err)
	}

	// After the lockout window passes, login should succeed again.
	time.Sleep(2100 * time.Millisecond)
	if _, err := svc.Authenticate("bob", "CorrectPass1", ""); err != nil {
		t.Fatalf("expected successful login after lockout expires, got %v", err)
	}
}

func TestTOTPEnableAndLogin(t *testing.T) {
	svc := newTestService(t)
	if err := svc.Register("carol", "CorrectPass1"); err != nil {
		t.Fatalf("register: %v", err)
	}
	user, err := svc.GetByUsername("carol")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}

	secret, _, err := svc.GenerateTOTPSecret("carol")
	if err != nil {
		t.Fatalf("generate totp secret: %v", err)
	}

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}

	if err := svc.ConfirmEnable2FA(user.ID, secret, code); err != nil {
		t.Fatalf("confirm enable 2fa: %v", err)
	}

	// Login without a TOTP code should now request one.
	if _, err := svc.Authenticate("carol", "CorrectPass1", ""); !errors.Is(err, ErrTOTPRequired) {
		t.Fatalf("expected ErrTOTPRequired, got %v", err)
	}

	// Login with a fresh valid code should succeed.
	freshCode, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	if _, err := svc.Authenticate("carol", "CorrectPass1", freshCode); err != nil {
		t.Fatalf("expected successful 2fa login, got %v", err)
	}

	// Disabling 2FA should allow a plain login again.
	user, _ = svc.GetByUsername("carol")
	if err := svc.Disable2FA(user); err != nil {
		t.Fatalf("disable 2fa: %v", err)
	}
	if _, err := svc.Authenticate("carol", "CorrectPass1", ""); err != nil {
		t.Fatalf("expected login to succeed after disabling 2fa, got %v", err)
	}
}

func TestSessionLifecycle(t *testing.T) {
	svc := newTestService(t)
	if err := svc.Register("dave", "CorrectPass1"); err != nil {
		t.Fatalf("register: %v", err)
	}
	user, err := svc.Authenticate("dave", "CorrectPass1", "")
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	sess, err := svc.CreateSession(user)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	if _, err := svc.ValidateSession(sess.Token); err != nil {
		t.Fatalf("expected valid session, got %v", err)
	}

	// SessionTimeout is 2s in the test config; wait for it to expire.
	time.Sleep(2100 * time.Millisecond)
	if _, err := svc.ValidateSession(sess.Token); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}

	// A logged-out (deleted) session should be reported as not found.
	sess2, err := svc.CreateSession(user)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := svc.EndSession(sess2.Token); err != nil {
		t.Fatalf("end session: %v", err)
	}
	if _, err := svc.ValidateSession(sess2.Token); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}
}
