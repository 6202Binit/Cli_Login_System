package config

import (
	"os"
	"strconv"
	"time"
)

// Config holds all runtime-tunable settings for the application.
// Every value can be overridden via environment variables so that
// docker-compose.yml can configure the app without touching code.
type Config struct {
	DBPath            string
	SessionTimeout    time.Duration
	MaxFailedAttempts int
	LockoutDuration   time.Duration
	Issuer            string // TOTP issuer name shown in Authenticator apps
}

func Load() *Config {
	return &Config{
		DBPath:            getEnv("DB_PATH", "/data/app.db"),
		SessionTimeout:    getEnvDuration("SESSION_TIMEOUT_MINUTES", 15*time.Minute),
		MaxFailedAttempts: getEnvInt("MAX_FAILED_ATTEMPTS", 5),
		LockoutDuration:   getEnvDuration("LOCKOUT_DURATION_MINUTES", 5*time.Minute),
		Issuer:            getEnv("TOTP_ISSUER", "CLI-Login-System"),
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

// getEnvDuration reads an integer number of MINUTES from the environment.
func getEnvDuration(key string, fallback time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return time.Duration(n) * time.Minute
		}
	}
	return fallback
}
