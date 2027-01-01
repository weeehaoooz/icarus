package idp

import (
	"context"
	"errors"
	"fmt"
	"sort"
)

// State is Icarus's desired state for everything the provider must hold.
type State struct {
	Tenants     []string     `json:"tenants"`
	Users       []User       `json:"users"`
	Assignments []Assignment `json:"assignments"`
}

type Options struct {
	Modules    []string // modules whose tenant-scoped roles Icarus manages; roles on other clients are never touched
	Apply      bool     // false = dry run: compute and report, change nothing
	MaxRevokes int      // refuse to revoke more than this many in one run (guards against a bad desired state); 0 = none allowed
	Force      bool     // allow an empty desired state to revoke everything
}

type Report struct {
	TenantsCreated []string     `json:"tenants_created,omitempty"`
	TenantsExtra   []string     `json:"tenants_extra,omitempty"` // in the provider, not in Icarus: reported, never deleted
	UsersSynced    int          `json:"users_synced"`
	Granted        []Assignment `json:"granted,omitempty"`
	Revoked        []Assignment `json:"revoked,omitempty"`
	Aborted        string       `json:"aborted,omitempty"`
	Errors         []string     `json:"errors,omitempty"`
	DryRun         bool         `json:"dry_run"`
}

// Reconcile converges the provider on desired. Order matters: tenants and users first, so grants can reference them;
// grants before revokes, so a failed run never leaves someone with less access than intended.
// It never deletes tenants or users, and it continues past per-item failures, returning them in the report.
func Reconcile(ctx context.Context, p Provider, desired State, o Options) (Report, error) {
	r := Report{DryRun: !o.Apply}
	actual, err := p.ListAssignments(ctx, o.Modules)
	if err != nil {
		return r, fmt.Errorf("list assignments: %w", err)
	}
	if len(desired.Assignments) == 0 && len(desired.Tenants) == 0 && len(actual) > 0 && !o.Force {
		r.Aborted = fmt.Sprintf("desired state is empty but the provider holds %d assignments; refusing (use Force)", len(actual))
		return r, errors.New(r.Aborted)
	}
	have, err := p.ListTenants(ctx)
	if err != nil {
		return r, fmt.Errorf("list tenants: %w", err)
	}
	haveSet, wantSet := toSet(have), toSet(desired.Tenants)
	for _, t := range desired.Tenants {
		if !haveSet[t] {
			r.TenantsCreated = append(r.TenantsCreated, t)
		}
	}
	for _, t := range have {
		if !wantSet[t] {
			r.TenantsExtra = append(r.TenantsExtra, t)
		}
	}
	sort.Strings(r.TenantsExtra)
	d := Diff(desired.Assignments, actual)
	if len(d.Unexpected) > o.MaxRevokes {
		r.Aborted = fmt.Sprintf("%d revokes needed, limit is %d; refusing to revoke anything", len(d.Unexpected), o.MaxRevokes)
		// Still converge upwards: grants and users are safe. Revokes are skipped.
		d.Unexpected = nil
	}
	r.UsersSynced = len(desired.Users)
	if !o.Apply {
		r.Granted, r.Revoked = d.Missing, d.Unexpected
		return r, nil
	}
	fail := func(what string, err error) { r.Errors = append(r.Errors, what+": "+err.Error()) }
	for _, t := range r.TenantsCreated {
		if err := p.EnsureTenant(ctx, t); err != nil {
			fail("tenant "+t, err)
		}
	}
	for _, u := range desired.Users {
		if err := p.EnsureUser(ctx, u); err != nil {
			fail("user "+u.Username, err)
		}
	}
	for _, a := range d.Missing {
		if err := p.Grant(ctx, a); err != nil {
			fail("grant "+a.Key(), err)
		} else {
			r.Granted = append(r.Granted, a)
		}
	}
	for _, a := range d.Unexpected {
		if err := p.Revoke(ctx, a); err != nil {
			fail("revoke "+a.Key(), err)
		} else {
			r.Revoked = append(r.Revoked, a)
		}
	}
	if len(r.Errors) > 0 {
		return r, fmt.Errorf("reconcile finished with %d errors", len(r.Errors))
	}
	return r, nil
}

func toSet(ss []string) map[string]bool {
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		m[s] = true
	}
	return m
}
