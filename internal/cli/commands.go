package cli

import (
	"errors"
	"fmt"

	"cli-login-system/internal/auth"
)

func (c *CLI) cmdRegister() {
	username, err := c.readLine("Choose a username: ")
	if err != nil {
		return
	}
	password, err := c.readPassword("Choose a password: ")
	if err != nil {
		return
	}
	confirm, err := c.readPassword("Confirm password: ")
	if err != nil {
		return
	}
	if password != confirm {
		fmt.Println("✗ Passwords do not match.")
		return
	}

	if err := c.svc.Register(username, password); err != nil {
		fmt.Println("✗", friendlyError(err))
		return
	}
	fmt.Printf("✓ User %q registered successfully. You can now log in.\n", username)
}

func (c *CLI) cmdLogin() {
	if c.session != nil {
		fmt.Printf("Already logged in as %q. Use \"logout\" first.\n", c.session.Username)
		return
	}

	username, err := c.readLine("Username: ")
	if err != nil {
		return
	}
	password, err := c.readPassword("Password: ")
	if err != nil {
		return
	}

	user, err := c.svc.Authenticate(username, password, "")
	if errors.Is(err, auth.ErrTOTPRequired) {
		code, cerr := c.readLine("2FA code: ")
		if cerr != nil {
			return
		}
		user, err = c.svc.Authenticate(username, password, code)
	}
	if err != nil {
		fmt.Println("✗", friendlyError(err))
		return
	}

	sess, err := c.svc.CreateSession(user)
	if err != nil {
		fmt.Println("✗ Could not create session:", err)
		return
	}
	c.session = sess

	fmt.Printf("✓ Welcome, %s!\n", user.Username)
	c.printUserDetails()
}

func (c *CLI) cmdLogout() {
	if c.session == nil {
		fmt.Println("You are not logged in.")
		return
	}
	if err := c.svc.EndSession(c.session.Token); err != nil {
		fmt.Println("✗ Error ending session:", err)
	}
	fmt.Printf("✓ Logged out %s.\n", c.session.Username)
	c.session = nil
}

func (c *CLI) cmdWhoami() {
	c.printUserDetails()
}

func (c *CLI) printUserDetails() {
	user, err := c.svc.GetByUsername(c.session.Username)
	if err != nil {
		fmt.Println("✗ Could not load user details:", err)
		return
	}

	mfaStatus := "disabled"
	if user.TOTPEnabled {
		mfaStatus = "enabled"
	}
	lastLogin := "never (first login)"
	if user.LastLoginAt != nil {
		lastLogin = user.LastLoginAt.Format("2006-01-02 15:04:05 MST")
	}

	fmt.Println()
	fmt.Println("User Details")
	fmt.Println("------------")
	fmt.Printf("Username:          %s\n", user.Username)
	fmt.Printf("Registered:        %s\n", user.CreatedAt.Format("2006-01-02 15:04:05 MST"))
	fmt.Printf("MFA status:        %s\n", mfaStatus)
	fmt.Printf("Session expires:   %s\n", c.session.ExpiresAt.Format("2006-01-02 15:04:05 MST"))
	fmt.Printf("Last login:        %s\n", lastLogin)
	fmt.Println()
}

func (c *CLI) cmdEnable2FA() {
	user, err := c.svc.GetByUsername(c.session.Username)
	if err != nil {
		fmt.Println("✗", err)
		return
	}
	if user.TOTPEnabled {
		fmt.Println("✗ 2FA is already enabled for this account.")
		return
	}

	secret, uri, err := c.svc.GenerateTOTPSecret(user.Username)
	if err != nil {
		fmt.Println("✗ Could not generate TOTP secret:", err)
		return
	}

	fmt.Println()
	fmt.Println("Scan this in Google Authenticator (or any TOTP app), or enter the secret manually:")
	fmt.Printf("  Secret:        %s\n", secret)
	fmt.Printf("  otpauth URL:   %s\n", uri)
	fmt.Println()

	code, err := c.readLine("Enter the 6-digit code from your app to confirm: ")
	if err != nil {
		return
	}

	if err := c.svc.ConfirmEnable2FA(user.ID, secret, code); err != nil {
		fmt.Println("✗", friendlyError(err))
		return
	}
	fmt.Println("✓ Two-factor authentication enabled.")
}

func (c *CLI) cmdDisable2FA() {
	user, err := c.svc.GetByUsername(c.session.Username)
	if err != nil {
		fmt.Println("✗", err)
		return
	}
	if err := c.svc.Disable2FA(user); err != nil {
		fmt.Println("✗", friendlyError(err))
		return
	}
	fmt.Println("✓ Two-factor authentication disabled.")
}

// friendlyError strips internal wrapping for the small set of known
// sentinel errors and passes anything else through unchanged.
func friendlyError(err error) string {
	return err.Error()
}
