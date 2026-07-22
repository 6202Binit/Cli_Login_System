// Package cli implements the interactive command-line interface: an
// input loop with history and tab-completion, plus the before/after
// login command sets described in the project spec.
package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/chzyer/readline"

	"cli-login-system/internal/auth"
	"cli-login-system/internal/models"
)

const historyFile = "/tmp/.cli-login-history"

var preLoginCommands = []string{"register", "login", "help", "exit"}
var postLoginCommands = []string{"whoami", "enable-2fa", "disable-2fa", "logout", "help", "exit"}

// CLI drives the interactive session.
type CLI struct {
	svc     *auth.Service
	rl      *readline.Instance
	session *models.Session // nil when logged out
}

func New(svc *auth.Service) (*CLI, error) {
	completer := readline.NewPrefixCompleter(
		readline.PcItem("register"),
		readline.PcItem("login"),
		readline.PcItem("whoami"),
		readline.PcItem("enable-2fa"),
		readline.PcItem("disable-2fa"),
		readline.PcItem("logout"),
		readline.PcItem("help"),
		readline.PcItem("exit"),
	)

	rl, err := readline.NewEx(&readline.Config{
		Prompt:          "login> ",
		HistoryFile:     historyFile,
		AutoComplete:    completer,
		InterruptPrompt: "^C",
		EOFPrompt:       "exit",
	})
	if err != nil {
		return nil, fmt.Errorf("init readline: %w", err)
	}

	return &CLI{svc: svc, rl: rl}, nil
}

func (c *CLI) Close() {
	c.rl.Close()
}

// Run starts the read-eval-print loop and blocks until the user exits.
func (c *CLI) Run() {
	fmt.Println("Containerized CLI Login System")
	fmt.Println(`Type "help" for a list of commands.`)

	for {
		c.rl.SetPrompt(c.prompt())
		line, err := c.rl.Readline()
		if errors.Is(err, readline.ErrInterrupt) {
			continue
		}
		if errors.Is(err, io.EOF) {
			fmt.Println("\nGoodbye!")
			return
		}
		if err != nil {
			fmt.Println("input error:", err)
			continue
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if c.dispatch(line) {
			fmt.Println("Goodbye!")
			return
		}
	}
}

func (c *CLI) prompt() string {
	if c.session != nil {
		return fmt.Sprintf("login(%s)> ", c.session.Username)
	}
	return "login> "
}

// dispatch executes a single command line. It returns true if the
// program should exit.
func (c *CLI) dispatch(line string) bool {
	cmd := strings.ToLower(strings.Fields(line)[0])

	// Every command needs a fresh look at session validity, since a
	// session can expire mid-conversation.
	c.refreshSession()

	switch cmd {
	case "help":
		c.printHelp()
	case "exit", "quit":
		return true
	case "register":
		c.cmdRegister()
	case "login":
		c.cmdLogin()
	case "logout":
		c.cmdLogout()
	case "whoami":
		c.requireAuth(c.cmdWhoami)
	case "enable-2fa":
		c.requireAuth(c.cmdEnable2FA)
	case "disable-2fa":
		c.requireAuth(c.cmdDisable2FA)
	default:
		fmt.Printf("Unknown command: %q. Type \"help\" for available commands.\n", cmd)
	}
	return false
}

// refreshSession clears c.session if it has expired, so isLoggedIn()
// and the prompt stay accurate.
func (c *CLI) refreshSession() {
	if c.session == nil {
		return
	}
	if _, err := c.svc.ValidateSession(c.session.Token); err != nil {
		fmt.Println("Your session has expired. Please log in again.")
		c.session = nil
	}
}

func (c *CLI) requireAuth(fn func()) {
	if c.session == nil {
		fmt.Println("You must be logged in to use this command. Try \"login\".")
		return
	}
	fn()
}

func (c *CLI) printHelp() {
	fmt.Println()
	if c.session == nil {
		fmt.Println("Available commands:")
		fmt.Println("  register    Create a new user")
		fmt.Println("  login       Log in with username/password (+ TOTP if enabled)")
		fmt.Println("  help        Show this help message")
		fmt.Println("  exit        Quit the program")
	} else {
		fmt.Println("Available commands:")
		fmt.Println("  whoami      Show current user details")
		fmt.Println("  enable-2fa  Enable TOTP-based two-factor authentication")
		fmt.Println("  disable-2fa Disable two-factor authentication")
		fmt.Println("  logout      End the current session")
		fmt.Println("  help        Show this help message")
		fmt.Println("  exit        Quit the program")
	}
	fmt.Println()
}

// readPassword reads a password from the terminal without echoing it.
// Falls back to a plain (visible) line read if raw mode isn't
// available, e.g. when stdin is piped, which is common in automated
// tests or CI environments.
func (c *CLI) readPassword(prompt string) (string, error) {
	b, err := c.rl.ReadPassword(prompt)
	if err != nil {
		line, ferr := c.rl.Readline()
		if ferr != nil {
			return "", err
		}
		return strings.TrimSpace(line), nil
	}
	return strings.TrimSpace(string(b)), nil
}

func (c *CLI) readLine(prompt string) (string, error) {
	c.rl.SetPrompt(prompt)
	defer c.rl.SetPrompt(c.prompt())
	line, err := c.rl.Readline()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
