package identity_test

// Phase 2 WP3: rows written before the switch hold usernames as subjects; the
// one-time migration rewrites them to public UUIDs and records that it ran.

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"icarus-workflow-ms/internal/identity"
	"icarus-workflow-ms/internal/repository"
)

var ids = map[string]string{
	"alice": "a11ce000-0000-4000-8000-000000000001",
	"bob":   "b0b00000-0000-4000-8000-000000000002",
}

func fakeDir(fail *bool) *identity.Directory {
	return identity.NewDirectory(func(qids, names []string) ([]identity.User, error) {
		if fail != nil && *fail {
			return nil, errors.New("auth-ms down")
		}
		var out []identity.User
		for n, id := range ids {
			for _, v := range append(append([]string{}, qids...), names...) {
				if v == n || v == id {
					out = append(out, identity.User{ID: id, Username: n})
					break
				}
			}
		}
		return out, nil
	}, time.Minute)
}

func TestP2WP3_MigrateSubjectsRewritesUsernamesOnce(t *testing.T) {
	db, err := repository.InitDB(filepath.Join(t.TempDir(), "wf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := repository.NewSQLRepository(db)
	for _, stmt := range []string{
		`INSERT INTO workflows (id, name, definition_key, status, created_by) VALUES ('wf-1','wf','k','ACTIVE','bob')`,
		`INSERT INTO access_carts (id, requester_id, status) VALUES ('c1','alice','IN_PROGRESS'), ('c2','ghost','DRAFT'), ('c3','` + ids["bob"] + `','DRAFT')`,
		`INSERT INTO access_cart_items (id, cart_id, role_id, role_name, status) VALUES ('i1','c1','r','r','IN_PROGRESS')`,
		`INSERT INTO executions (id, workflow_id, cart_item_id, status) VALUES ('e1','wf-1','i1','IN_PROGRESS')`,
		`INSERT INTO execution_nodes (id, execution_id, node_id, node_name, assigned_to_user_id, acted_by_user_id, status) VALUES ('n1','e1','x','X','bob','bob','APPROVED')`,
		`INSERT INTO audit_logs (id, entity_type, entity_id, actor_user_id, action) VALUES ('l1','CART','c1','alice','SUBMITTED'), ('l2','CART','c1','system','STARTED')`,
		`INSERT INTO sse_notifications (id, user_id, event_type, payload) VALUES ('s1','bob','inbox.new','{}')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	fail := true
	var logs []string
	logf := func(f string, a ...interface{}) { logs = append(logs, f) }
	if err := identity.MigrateSubjects(repo, fakeDir(&fail), logf); err == nil {
		t.Fatal("auth-ms down: want an error so the caller retries")
	}
	if done, _ := repo.IdentityMigrationDone(identity.SubjectMigration); done {
		t.Fatal("must not be marked done after a failed attempt")
	}
	fail = false
	if err := identity.MigrateSubjects(repo, fakeDir(&fail), logf); err != nil {
		t.Fatal(err)
	}

	one := func(q string) string {
		var v string
		if err := db.QueryRow(q).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v
	}
	for q, want := range map[string]string{
		`SELECT requester_id FROM access_carts WHERE id='c1'`: ids["alice"],
		`SELECT requester_id FROM access_carts WHERE id='c2'`: "ghost", // unknown user: kept
		`SELECT requester_id FROM access_carts WHERE id='c3'`: ids["bob"],
		`SELECT assigned_to_user_id FROM execution_nodes`:     ids["bob"],
		`SELECT acted_by_user_id FROM execution_nodes`:        ids["bob"],
		`SELECT actor_user_id FROM audit_logs WHERE id='l1'`:  ids["alice"],
		`SELECT actor_user_id FROM audit_logs WHERE id='l2'`:  "system",
		`SELECT created_by FROM workflows`:                    ids["bob"],
		`SELECT user_id FROM sse_notifications`:               ids["bob"],
	} {
		if got := one(q); got != want {
			t.Errorf("%s = %q, want %q", q, got, want)
		}
	}
	if done, _ := repo.IdentityMigrationDone(identity.SubjectMigration); !done {
		t.Error("migration not marked done")
	}
	if !strings.Contains(strings.Join(logs, "\n"), "unresolved") {
		t.Errorf("unresolved values should be logged: %v", logs)
	}

	// A second run is a no-op, even for rows that look legacy.
	if _, err := db.Exec(`UPDATE access_carts SET requester_id='alice' WHERE id='c3'`); err != nil {
		t.Fatal(err)
	}
	if err := identity.MigrateSubjects(repo, fakeDir(&fail), logf); err != nil {
		t.Fatal(err)
	}
	if got := one(`SELECT requester_id FROM access_carts WHERE id='c3'`); got != "alice" {
		t.Errorf("second run changed data: got %q", got)
	}
}

func TestP2WP3_DirectoryNamesAndSubjects(t *testing.T) {
	d := fakeDir(nil)
	if n := d.Names(ids["alice"], "system", "", ids["bob"]); n[ids["alice"]] != "alice" || n[ids["bob"]] != "bob" || len(n) != 2 {
		t.Errorf("Names: %v", n)
	}
	if sub, ok := d.SubjectFor("bob"); !ok || sub != ids["bob"] {
		t.Errorf("SubjectFor(bob) = %q, %v", sub, ok)
	}
	if sub, ok := d.SubjectFor(ids["alice"]); !ok || sub != ids["alice"] {
		t.Errorf("SubjectFor(alice id) = %q, %v", sub, ok)
	}
	if _, ok := d.SubjectFor("nobody"); ok {
		t.Error("unknown username must not resolve")
	}
	var nilDir *identity.Directory
	if nilDir.Name("x") != "x" || len(nilDir.Names("x")) != 0 {
		t.Error("nil directory must fall back to the input")
	}
}
