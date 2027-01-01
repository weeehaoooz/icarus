// Package idp is the only place Icarus talks to an identity provider. Everything else depends on Provider,
// so the provider (Keycloak today) stays swappable. SPIKE: see brain/decisions/icarus-identity-provider.md.
package idp

import (
	"context"
	"fmt"
	"time"
)

// Assignment is one governed grant: user U holds Role on Module within Tenant.
// UserID is the provider's stable user ID, which is also the token `sub`.
type Assignment struct {
	UserID string `json:"user_id"`
	Tenant string `json:"tenant"`
	Module string `json:"module"`
	Role   string `json:"role"`
}

func (a Assignment) Key() string { return a.UserID + "|" + a.Tenant + "|" + a.Module + "|" + a.Role }

// User is the identity Icarus governs. ID is Icarus's immutable public_id and must equal the provider's user ID (the token `sub`).
type User struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Email     string `json:"email"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Enabled   bool   `json:"enabled"`
}

// Provider is the narrow interface. All methods must be idempotent: applying twice equals applying once.
type Provider interface {
	EnsureTenant(ctx context.Context, tenant string) error
	ListTenants(ctx context.Context) ([]string, error)
	// EnsureUser creates the user with u.ID if missing, otherwise updates profile and enabled state. It never touches credentials.
	EnsureUser(ctx context.Context, u User) error
	Grant(ctx context.Context, a Assignment) error
	Revoke(ctx context.Context, a Assignment) error
	// ListAssignments returns every tenant-scoped role assignment on the given modules (for drift detection).
	ListAssignments(ctx context.Context, modules []string) ([]Assignment, error)
}

type Op string

const (
	OpGrant  Op = "grant"
	OpRevoke Op = "revoke"
)

// Intent is what Icarus records first (the outbox row) and then applies to the provider.
type Intent struct {
	Op         Op         `json:"op"`
	Assignment Assignment `json:"assignment"`
}

// Apply performs one intent. Safe to retry.
func Apply(ctx context.Context, p Provider, in Intent) error {
	switch in.Op {
	case OpGrant:
		return p.Grant(ctx, in.Assignment)
	case OpRevoke:
		return p.Revoke(ctx, in.Assignment)
	}
	return fmt.Errorf("idp: unknown op %q", in.Op)
}

// ApplyWithRetry retries with exponential backoff. The caller keeps the intent in the outbox until this returns nil.
func ApplyWithRetry(ctx context.Context, p Provider, in Intent, attempts int, base time.Duration) error {
	var err error
	for i := 0; i < attempts; i++ {
		if err = Apply(ctx, p, in); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(base << i):
		}
	}
	return fmt.Errorf("idp: %s %s failed after %d attempts: %w", in.Op, in.Assignment.Key(), attempts, err)
}

// Drift is the difference between what Icarus says should exist and what the provider holds.
type Drift struct {
	Missing    []Assignment `json:"missing"`    // desired but not in the provider: re-apply
	Unexpected []Assignment `json:"unexpected"` // in the provider but not desired: granted outside Icarus
}

func (d Drift) Empty() bool { return len(d.Missing) == 0 && len(d.Unexpected) == 0 }

// Diff compares desired (Icarus) against actual (provider).
func Diff(desired, actual []Assignment) Drift {
	want, have := map[string]Assignment{}, map[string]Assignment{}
	for _, a := range desired {
		want[a.Key()] = a
	}
	for _, a := range actual {
		have[a.Key()] = a
	}
	var d Drift
	for k, a := range want {
		if _, ok := have[k]; !ok {
			d.Missing = append(d.Missing, a)
		}
	}
	for k, a := range have {
		if _, ok := want[k]; !ok {
			d.Unexpected = append(d.Unexpected, a)
		}
	}
	return d
}
