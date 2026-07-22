# Containerized CLI Login System (Go + SQLite)

A secure, interactive command-line login system with user registration,
password authentication, optional TOTP-based 2FA (Google Authenticator
compatible), account lockout, and session management — containerized
with Docker and backed by SQLite.

## Features

- **User registration** — username + password, with validation
  (3-32 char usernames, 8+ char passwords).
- **Login** — password auth, plus TOTP code if 2FA is enabled.
- **Optional 2FA** — TOTP-based, works with Google Authenticator, Authy,
  1Password, etc. Enable/disable at any time after logging in.
- **Secure password storage** — bcrypt hashing (cost factor: default).
- **Account lockout** — accounts lock for a configurable duration after
  a configurable number of consecutive failed attempts (password *or*
  TOTP failures both count).
- **Session management** — random 256-bit session tokens with a
  configurable timeout, stored server-side in SQLite.
- **Interactive CLI** — command history and tab-completion (via
  `chzyer/readline`), clear success/error feedback, `help` command.
- **SQLite persistence** — schema auto-applied on startup, data
  persisted across container restarts via a Docker named volume.
- **Unit tests** — covering registration, login, lockout, 2FA, and
  session expiry.

## Tech Stack

| Concern           | Library                                  |
|--------------------|-------------------------------------------|
| Password hashing   | `golang.org/x/crypto/bcrypt`             |
| TOTP 2FA           | `github.com/pquerna/otp`                 |
| SQLite driver      | `github.com/mattn/go-sqlite3` (cgo)      |
| Interactive prompt | `github.com/chzyer/readline`             |

Dependencies are **vendored** (see `vendor/`), so `docker build` needs
no network access and builds are fully reproducible.

## Project Structure

```
.
├── cmd/main.go                # entry point
├── internal/
│   ├── config/config.go       # env-driven configuration
│   ├── models/models.go       # User, Session structs
│   ├── db/db.go               # SQLite connection + schema migration
│   ├── auth/
│   │   ├── auth.go            # register / authenticate / lockout
│   │   ├── totp.go            # TOTP 2FA enable / disable / validate
│   │   ├── session.go         # session create / validate / end
│   │   └── auth_test.go       # unit tests
│   └── cli/
│       ├── cli.go             # REPL loop, prompt, history/completion
│       └── commands.go        # command implementations
├── migrations/001_init.sql    # versioned schema (kept in sync with db.go)
├── Dockerfile                 # multi-stage build
├── docker-compose.yml
└── vendor/                    # vendored Go dependencies
```

## Quick Start (Docker — recommended)

Requires Docker and Docker Compose.

```bash
# Build the image
docker compose build

# Run interactively (a real TTY is required for the CLI prompt)
docker compose run --rm cli-login-system
```

Data is stored in the named volume `sqlite-data`, mounted at `/data`
inside the container, so it survives `docker compose down` /
container recreation. To wipe all data:

```bash
docker compose down -v
```

### Configuration (environment variables)

Set these in `docker-compose.yml` or on the `docker run` command line:

| Variable                    | Default                | Description                              |
|------------------------------|-------------------------|-------------------------------------------|
| `DB_PATH`                   | `/data/app.db`          | Path to the SQLite database file          |
| `SESSION_TIMEOUT_MINUTES`   | `15`                    | Minutes before a session auto-expires     |
| `MAX_FAILED_ATTEMPTS`       | `5`                     | Failed logins before lockout              |
| `LOCKOUT_DURATION_MINUTES`  | `5`                     | Minutes an account stays locked           |
| `TOTP_ISSUER`               | `CLI-Login-System`      | Issuer name shown in authenticator apps   |

## Running Locally (without Docker)

Requires Go 1.22+ and a C toolchain (gcc), since the SQLite driver
uses cgo.

```bash
go build -mod=vendor -o cli-login-system ./cmd
DB_PATH=./app.db ./cli-login-system
```

## Usage Guide

On startup you'll see a prompt. Commands available **before login**:

```
login> help

Available commands:
  register    Create a new user
  login       Log in with username/password (+ TOTP if enabled)
  help        Show this help message
  exit        Quit the program
```

### Register + log in

```
login> register
Choose a username: alice
Choose a password: ********
Confirm password: ********
✓ User "alice" registered successfully. You can now log in.

login> login
Username: alice
Password: ********
✓ Welcome, alice!

User Details
------------
Username:          alice
Registered:        2026-07-21 08:36:18 UTC
MFA status:        disabled
Session expires:   2026-07-21 08:51:18 UTC
Last login:        2026-07-21 08:36:18 UTC
```

Commands available **after login**:

```
login(alice)> help

Available commands:
  whoami      Show current user details
  enable-2fa  Enable TOTP-based two-factor authentication
  disable-2fa Disable two-factor authentication
  logout      End the current session
  help        Show this help message
  exit        Quit the program
```

### Enable 2FA

```
login(alice)> enable-2fa

Scan this in Google Authenticator (or any TOTP app), or enter the secret manually:
  Secret:        JBSWY3DPEHPK3PXP...
  otpauth URL:   otpauth://totp/CLI-Login-System:alice?secret=...&issuer=CLI-Login-System

Enter the 6-digit code from your app to confirm: 123456
✓ Two-factor authentication enabled.
```

From then on, `login` will prompt for a 2FA code after the password.

### Account lockout

After `MAX_FAILED_ATTEMPTS` consecutive wrong passwords/codes, the
account locks for `LOCKOUT_DURATION_MINUTES`:

```
login> login
Username: alice
Password: ********
✗ account is locked due to too many failed attempts
```

## Database Schema

See `migrations/001_init.sql`. Summary:

- **`users`** — id, username (unique), password_hash, totp_secret,
  totp_enabled, created_at, last_login_at, failed_attempts,
  locked_until.
- **`sessions`** — token (PK), user_id (FK → users, cascade delete),
  created_at, expires_at.

The schema is applied automatically on every startup via
`CREATE TABLE IF NOT EXISTS`, so no manual migration step is required.

## Security Notes

- Passwords are hashed with bcrypt (never stored or logged in plain
  text).
- Login failures don't reveal whether a username exists — both
  "unknown user" and "wrong password" return the same generic error.
- Session tokens are 256-bit random values (`crypto/rand`), stored
  server-side; nothing sensitive is embedded in the token itself.
- 2FA secrets are only persisted after the user proves possession of
  a working authenticator (via `ConfirmEnable2FA`), preventing
  accidental lockouts from a mistyped/unset authenticator app.

## Running Tests

```bash
go test -mod=vendor ./... -v
```

Covers: registration + validation, wrong-password handling, account
lockout and recovery after the lockout window, TOTP secret generation
+ enable + login-with-2FA, 2FA disable, and session creation /
expiry / logout.

## Notes / Assumptions

- SQLite was chosen per the assignment's "recommended for simplicity"
  guidance. The single-writer nature of SQLite is fine here since the
  app is a single-user CLI process per container instance.
- The CLI reads passwords with echo disabled via `readline`'s built-in
  password mode, falling back to a plain line read when stdin isn't a
  TTY (e.g., piped input in automated tests).
