package identity

import (
	"errors"
	"testing"
	"time"
)

type fakeRoleStore struct {
	done    map[string]bool
	values  []string
	applied map[string]string
}

func (f *fakeRoleStore) IdentityMigrationDone(n string) (bool, error) { return f.done[n], nil }
func (f *fakeRoleStore) DistinctStepRoles() ([]string, error)         { return f.values, nil }
func (f *fakeRoleStore) RewriteStepRoles(m map[string]string) (int64, error) {
	f.applied = m
	return int64(len(m)), nil
}
func (f *fakeRoleStore) MarkIdentityMigrationDone(n string) error { f.done[n] = true; return nil }

// Phase 2 WP4: stored step role names become role IDs; IDs, unknown and ambiguous
// names (left out by auth-ms) stay as they are; the migration runs once.
func TestMigrateStepRoles(t *testing.T) {
	calls := 0
	dir := NewRoleDirectory(func(refs []string) ([]Role, error) {
		calls++
		var out []Role
		for _, r := range refs {
			switch r {
			case "approvers":
				out = append(out, Role{Ref: r, ID: "module-1:approvers", Name: "approvers"})
			case "module-1:leads":
				out = append(out, Role{Ref: r, ID: r, Name: "leads"})
			}
		}
		return out, nil
	}, time.Minute)
	store := &fakeRoleStore{done: map[string]bool{}, values: []string{"approvers", "module-1:leads", "ambiguous", "gone"}}
	var logged string
	logf := func(f string, a ...interface{}) { logged = f }

	if err := MigrateStepRoles(store, dir, logf); err != nil {
		t.Fatal(err)
	}
	if len(store.applied) != 1 || store.applied["approvers"] != "module-1:approvers" {
		t.Errorf("rewrite: want only approvers -> module-1:approvers, got %v", store.applied)
	}
	if !store.done[RoleMigration] || logged == "" {
		t.Errorf("migration not recorded or not logged")
	}
	if err := MigrateStepRoles(store, dir, logf); err != nil || calls != 1 {
		t.Errorf("second run: want no resolver call, got %d calls, err %v", calls, err)
	}

	// Execution-start resolution, cached; a failing resolver resolves nothing.
	if id, ok := dir.RoleIDFor("approvers"); !ok || id != "module-1:approvers" {
		t.Errorf("RoleIDFor: got %q %v", id, ok)
	}
	broken := NewRoleDirectory(func([]string) ([]Role, error) { return nil, errors.New("down") }, time.Minute)
	if _, ok := broken.RoleIDFor("approvers"); ok {
		t.Errorf("resolver down: want not resolved")
	}
	if err := MigrateStepRoles(&fakeRoleStore{done: map[string]bool{}, values: []string{"x"}}, broken, logf); err == nil {
		t.Errorf("resolver down: migration must report an error so it retries")
	}
	var nilDir *RoleDirectory
	if _, ok := nilDir.RoleIDFor("approvers"); ok {
		t.Errorf("nil directory resolves nothing")
	}
}
