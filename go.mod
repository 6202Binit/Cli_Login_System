module cli-login-system

go 1.22.2

require (
	github.com/chzyer/readline v1.5.1
	github.com/mattn/go-sqlite3 v1.14.22
	github.com/pquerna/otp v1.4.0
	golang.org/x/crypto v0.24.0
)

require (
	github.com/boombuler/barcode v1.0.1-0.20190219062509-6c824513bacc // indirect
	golang.org/x/sys v0.21.0 // indirect
)

replace (
	github.com/chzyer/logex => /home/claude/gh-logex
	github.com/chzyer/readline => /home/claude/gh-readline
	github.com/mattn/go-sqlite3 => /home/claude/gh-sqlite3
	github.com/pquerna/otp => /home/claude/gh-otp
	golang.org/x/crypto => /home/claude/gh-crypto
	golang.org/x/sys => /home/claude/gh-sys
)
