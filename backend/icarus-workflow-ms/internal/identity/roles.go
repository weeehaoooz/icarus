package identity

// Role references (Phase 2 WP4). Token roles are role IDs ("<module>:<name>").
// Templates written before WP4 name ROLE candidates by role name, so workflow-ms
// turns a reference into a role ID through auth-ms POST /api/v1/internal/roles/resolve:
// a role ID stays, the name of exactly one global role becomes its ID, anything
// else (unknown, ambiguous) is not resolved and is kept as-is, which matches no
// token (fail closed).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Role is one resolved role reference.
type Role struct {
	Ref  string `json:"ref"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// RoleResolveFunc resolves role references; unresolved ones are absent.
type RoleResolveFunc func(refs []string) ([]Role, error)

// HTTPRoleResolver calls auth-ms. post is usually svcauth.Client.Post.
func HTTPRoleResolver(authInternalURL string, post func(url, contentType string, body io.Reader) (*http.Response, error)) RoleResolveFunc {
	return func(refs []string) ([]Role, error) {
		if len(refs) == 0 {
			return nil, nil
		}
		body, _ := json.Marshal(map[string][]string{"refs": refs})
		resp, err := post(authInternalURL+"/api/v1/internal/roles/resolve", "application/json", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("resolve roles: auth-ms returned %d", resp.StatusCode)
		}
		var out struct {
			Roles []Role `json:"roles"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return nil, err
		}
		return out.Roles, nil
	}
}

// RoleDirectory caches role resolution. Safe on a nil receiver (returns not resolved).
type RoleDirectory struct {
	resolve RoleResolveFunc
	ttl     time.Duration
	mu      sync.Mutex
	byRef   map[string]entry
}

// NewRoleDirectory wraps a resolver with a cache of the given TTL.
func NewRoleDirectory(resolve RoleResolveFunc, ttl time.Duration) *RoleDirectory {
	return &RoleDirectory{resolve: resolve, ttl: ttl, byRef: map[string]entry{}}
}

// RoleIDFor returns the role ID for a reference (role ID or unique role name).
func (d *RoleDirectory) RoleIDFor(ref string) (string, bool) {
	if d == nil || ref == "" {
		return "", false
	}
	d.mu.Lock()
	if e, ok := d.byRef[ref]; ok && time.Since(e.at) < d.ttl {
		d.mu.Unlock()
		return e.val, true
	}
	d.mu.Unlock()
	m, err := d.RoleIDs([]string{ref})
	if err != nil {
		return "", false
	}
	id, ok := m[ref]
	return id, ok
}

// RoleIDs resolves several references in chunks; unresolved refs are absent.
func (d *RoleDirectory) RoleIDs(refs []string) (map[string]string, error) {
	out := map[string]string{}
	if d == nil {
		return out, nil
	}
	for len(refs) > 0 {
		var chunk []string
		chunk, refs = take(refs, 200)
		roles, err := d.resolve(chunk)
		if err != nil {
			return nil, err
		}
		now := time.Now()
		d.mu.Lock()
		for _, r := range roles {
			out[r.Ref] = r.ID
			d.byRef[r.Ref] = entry{val: r.ID, at: now}
		}
		d.mu.Unlock()
	}
	return out, nil
}

// RoleMigration is the name recorded once stored role names are rewritten to IDs.
const RoleMigration = "p2wp4_role_names_to_ids"

// RoleStore is the part of the repository the role migration needs.
type RoleStore interface {
	IdentityMigrationDone(name string) (bool, error)
	DistinctStepRoles() ([]string, error)
	RewriteStepRoles(mapping map[string]string) (int64, error)
	MarkIdentityMigrationDone(name string) error
}

// MigrateStepRoles rewrites execution_nodes.assigned_to_role values written before
// WP4 (role names) to role IDs, once. Unresolvable values are kept and logged.
// Templates are not rewritten: their ROLE candidates resolve at execution start.
func MigrateStepRoles(store RoleStore, dir *RoleDirectory, logf func(string, ...interface{})) error {
	if done, err := store.IdentityMigrationDone(RoleMigration); err != nil || done {
		return err
	}
	values, err := store.DistinctStepRoles()
	if err != nil {
		return err
	}
	if len(values) > 0 {
		resolved, err := dir.RoleIDs(values)
		if err != nil {
			return err
		}
		mapping := map[string]string{}
		var unresolved []string
		for _, v := range values {
			id, ok := resolved[v]
			switch {
			case !ok:
				unresolved = append(unresolved, v)
			case id != v:
				mapping[v] = id
			}
		}
		n, err := store.RewriteStepRoles(mapping)
		if err != nil {
			return err
		}
		sort.Strings(unresolved)
		logf("[identity] migrated %d step role names to role IDs (%d rows); unresolved, kept as-is: %v", len(mapping), n, unresolved)
	} else {
		logf("[identity] no step roles to migrate")
	}
	return store.MarkIdentityMigrationDone(RoleMigration)
}

// MigrateStepRolesInBackground retries MigrateStepRoles until it succeeds.
func MigrateStepRolesInBackground(store RoleStore, dir *RoleDirectory, logf func(string, ...interface{})) {
	go func() {
		delay := 2 * time.Second
		for {
			if err := MigrateStepRoles(store, dir, logf); err == nil {
				return
			} else {
				logf("[identity] step role migration not done yet (%v); retrying in %s", err, delay)
			}
			time.Sleep(delay)
			if delay < time.Minute {
				delay *= 2
			}
		}
	}()
}
