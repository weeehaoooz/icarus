// Package bootstrap creates the first platform admin at startup (Security WP4, F8).
//
// There is no default admin account. The admin comes from the environment (a Secret
// in Helm): ICARUS_BOOTSTRAP_ADMIN_USERNAME (default "admin") and
// ICARUS_BOOTSTRAP_ADMIN_PASSWORD or ICARUS_BOOTSTRAP_ADMIN_PASSWORD_FILE. Bootstrapped
// admins are flagged must_change_password. The password is never logged, except a
// generated one in dev (ICARUS_ENV=dev), printed once.
package bootstrap

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"icarus-auth-ms/internal/repository"

	"golang.org/x/crypto/bcrypt"
)

// LegacyDefaultPassword is the password the old seed gave the admin account.
const LegacyDefaultPassword = "admin123"

// MinPasswordLength applies to a supplied bootstrap password.
const MinPasswordLength = 12

type Config struct {
	Dev      bool   // ICARUS_ENV=dev
	Username string // default "admin"
	Password string // from _PASSWORD or _PASSWORD_FILE; empty if not supplied
}

// Logf receives progress messages. It never receives a supplied password.
type Logf func(format string, args ...any)

// ConfigFromEnv reads the bootstrap settings.
func ConfigFromEnv() (Config, error) {
	cfg := Config{
		Dev:      strings.EqualFold(os.Getenv("ICARUS_ENV"), "dev"),
		Username: os.Getenv("ICARUS_BOOTSTRAP_ADMIN_USERNAME"),
		Password: os.Getenv("ICARUS_BOOTSTRAP_ADMIN_PASSWORD"),
	}
	if cfg.Username == "" {
		cfg.Username = "admin"
	}
	if f := os.Getenv("ICARUS_BOOTSTRAP_ADMIN_PASSWORD_FILE"); f != "" {
		if cfg.Password != "" {
			return cfg, errors.New("set only one of ICARUS_BOOTSTRAP_ADMIN_PASSWORD and ICARUS_BOOTSTRAP_ADMIN_PASSWORD_FILE")
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return cfg, fmt.Errorf("read ICARUS_BOOTSTRAP_ADMIN_PASSWORD_FILE: %w", err)
		}
		cfg.Password = strings.TrimRight(string(b), "\r\n")
	}
	return cfg, nil
}

// Run makes sure a usable platform admin exists, and refuses to start (returns an
// error) outside dev when none can be created or the legacy default password works.
func Run(repo *repository.SQLRepository, cfg Config, logf Logf) error {
	if cfg.Password != "" {
		if len(cfg.Password) < MinPasswordLength || cfg.Password == LegacyDefaultPassword {
			return fmt.Errorf("bootstrap admin password must be at least %d characters and not the old default", MinPasswordLength)
		}
	}

	user, err := repo.GetUserByUsername(cfg.Username)
	if err != nil && err.Error() != "user not found" {
		return fmt.Errorf("look up bootstrap admin: %w", err)
	}

	if user == nil {
		password := cfg.Password
		generated := false
		if password == "" {
			n, err := repo.CountActivePlatformAdmins()
			if err != nil {
				return fmt.Errorf("count platform admins: %w", err)
			}
			if n > 0 {
				logf("bootstrap: %d platform admin(s) exist; not creating %q", n, cfg.Username)
				return nil
			}
			if !cfg.Dev {
				return errors.New("no platform admin exists: set ICARUS_BOOTSTRAP_ADMIN_PASSWORD or ICARUS_BOOTSTRAP_ADMIN_PASSWORD_FILE (or ICARUS_ENV=dev for a generated one)")
			}
			if password, err = randomPassword(); err != nil {
				return err
			}
			generated = true
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return fmt.Errorf("hash bootstrap password: %w", err)
		}
		id, err := repo.CreateUser(cfg.Username, "", "System", "Admin", string(hash))
		if err != nil {
			return fmt.Errorf("create bootstrap admin: %w", err)
		}
		if err := repo.SetUserPassword(id, string(hash), true); err != nil {
			return fmt.Errorf("flag bootstrap admin: %w", err)
		}
		if err := repo.AssignPlatformAdminRole(id); err != nil {
			return err
		}
		if generated {
			logf("bootstrap (DEV ONLY): created platform admin %q with generated password %s ; it must be changed at first login", cfg.Username, password)
		} else {
			logf("bootstrap: created platform admin %q from the supplied password; it must be changed at first login", cfg.Username)
		}
		return nil
	}

	// The account exists. Keep it a platform admin, as the old seed did.
	if err := repo.AssignPlatformAdminRole(user.ID); err != nil {
		return err
	}
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(LegacyDefaultPassword)) != nil {
		if cfg.Password != "" {
			logf("bootstrap: %q already has its own password; ignoring the supplied bootstrap password", cfg.Username)
		}
		return nil
	}

	// The legacy default password still works.
	switch {
	case cfg.Password != "":
		hash, err := bcrypt.GenerateFromPassword([]byte(cfg.Password), bcrypt.DefaultCost)
		if err != nil {
			return fmt.Errorf("hash bootstrap password: %w", err)
		}
		if err := repo.SetUserPassword(user.ID, string(hash), true); err != nil {
			return fmt.Errorf("reset default password: %w", err)
		}
		if err := repo.DeleteUserRefreshTokens(user.ID); err != nil {
			return fmt.Errorf("revoke sessions after reset: %w", err)
		}
		logf("bootstrap: replaced the default password of %q with the supplied one and revoked its sessions; it must be changed at next login", cfg.Username)
		return nil
	case cfg.Dev:
		logf("bootstrap WARNING (dev): %q still uses the old default password; change it or set ICARUS_BOOTSTRAP_ADMIN_PASSWORD", cfg.Username)
		return nil
	default:
		return fmt.Errorf("%q still uses the old default password: set ICARUS_BOOTSTRAP_ADMIN_PASSWORD (or _FILE) and restart to replace it", cfg.Username)
	}
}

func randomPassword() (string, error) {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
