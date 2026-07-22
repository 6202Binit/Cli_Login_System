// Command cli-login-system is a containerized, interactive CLI that
// provides user registration, password authentication, optional
// TOTP-based 2FA, account lockout, and session management, backed by
// SQLite.
package main

import (
	"fmt"
	"os"

	"cli-login-system/internal/auth"
	"cli-login-system/internal/cli"
	"cli-login-system/internal/config"
	"cli-login-system/internal/db"
)

func main() {
	cfg := config.Load()

	conn, err := db.Open(cfg.DBPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fatal: could not open database:", err)
		os.Exit(1)
	}
	defer conn.Close()

	svc := auth.New(conn, cfg)

	app, err := cli.New(svc)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fatal: could not start CLI:", err)
		os.Exit(1)
	}
	defer app.Close()

	app.Run()
}
