package idp

import (
	"context"
	"errors"
	"testing"
)

// fake is an in-memory Provider.
type fake struct {
	tenants   map[string]bool
	users     map[string]User
	assigned  map[string]Assignment
	failGrant map[string]bool
	calls     int
}

func newFake() *fake {
	return &fake{tenants: map[string]bool{}, users: map[string]User{}, assigned: map[string]Assignment{}, failGrant: map[string]bool{}}
}
func (f *fake) EnsureTenant(_ context.Context, t string) error {
	f.calls++
	f.tenants[t] = true
	return nil
}
func (f *fake) ListTenants(context.Context) ([]string, error) {
	var out []string
	for t := range f.tenants {
		out = append(out, t)
	}
	return out, nil
}
func (f *fake) EnsureUser(_ context.Context, u User) error { f.calls++; f.users[u.ID] = u; return nil }
func (f *fake) Grant(_ context.Context, a Assignment) error {
	f.calls++
	if f.failGrant[a.Key()] {
		return errors.New("boom")
	}
	f.assigned[a.Key()] = a
	return nil
}
func (f *fake) Revoke(_ context.Context, a Assignment) error {
	f.calls++
	delete(f.assigned, a.Key())
	return nil
}
func (f *fake) ListAssignments(context.Context, []string) ([]Assignment, error) {
	var out []Assignment
	for _, a := range f.assigned {
		out = append(out, a)
	}
	return out, nil
}

func asg(u, t, r string) Assignment { return Assignment{UserID: u, Tenant: t, Module: "m", Role: r} }

func TestReconcileDryRunChangesNothing(t *testing.T) {
	f := newFake()
	f.assigned[asg("9", "acme", "admin").Key()] = asg("9", "acme", "admin")
	r, err := Reconcile(context.Background(), f, State{Tenants: []string{"acme"}, Assignments: []Assignment{asg("1", "acme", "admin")}}, Options{MaxRevokes: 5})
	if err != nil || !r.DryRun || f.calls != 0 || len(r.Granted) != 1 || len(r.Revoked) != 1 || len(r.TenantsCreated) != 1 {
		t.Fatalf("err=%v calls=%d report=%+v", err, f.calls, r)
	}
}

func TestReconcileApplyConvergesAndIsIdempotent(t *testing.T) {
	f := newFake()
	f.tenants["old"] = true
	f.assigned[asg("9", "acme", "admin").Key()] = asg("9", "acme", "admin")
	want := State{Tenants: []string{"acme"}, Users: []User{{ID: "1", Username: "a", Enabled: true}}, Assignments: []Assignment{asg("1", "acme", "admin")}}
	r, err := Reconcile(context.Background(), f, want, Options{Apply: true, MaxRevokes: 5})
	if err != nil || len(f.assigned) != 1 || f.assigned[asg("1", "acme", "admin").Key()].UserID != "1" || !f.tenants["acme"] || f.users["1"].Username != "a" {
		t.Fatalf("err=%v report=%+v state=%+v", err, r, f.assigned)
	}
	if len(r.TenantsExtra) != 1 || r.TenantsExtra[0] != "old" || !f.tenants["old"] {
		t.Fatalf("extra tenants must be reported and never deleted: %+v", r)
	}
	r2, err := Reconcile(context.Background(), f, want, Options{Apply: true, MaxRevokes: 5})
	if err != nil || len(r2.Granted) != 0 || len(r2.Revoked) != 0 {
		t.Fatalf("second run must be a no-op: %+v err=%v", r2, err)
	}
}

func TestReconcileRefusesEmptyDesiredState(t *testing.T) {
	f := newFake()
	f.assigned[asg("1", "acme", "admin").Key()] = asg("1", "acme", "admin")
	if _, err := Reconcile(context.Background(), f, State{}, Options{Apply: true, MaxRevokes: 100}); err == nil || len(f.assigned) != 1 {
		t.Fatalf("empty desired state must not wipe the provider: err=%v assigned=%d", err, len(f.assigned))
	}
	if _, err := Reconcile(context.Background(), f, State{}, Options{Apply: true, MaxRevokes: 100, Force: true}); err != nil || len(f.assigned) != 0 {
		t.Fatalf("Force should allow it: err=%v", err)
	}
}

func TestReconcileRevokeLimitStillGrants(t *testing.T) {
	f := newFake()
	for _, u := range []string{"7", "8", "9"} {
		f.assigned[asg(u, "acme", "admin").Key()] = asg(u, "acme", "admin")
	}
	r, _ := Reconcile(context.Background(), f, State{Tenants: []string{"acme"}, Assignments: []Assignment{asg("1", "acme", "admin")}}, Options{Apply: true, MaxRevokes: 1})
	if r.Aborted == "" || len(f.assigned) != 4 || len(r.Granted) != 1 || len(r.Revoked) != 0 {
		t.Fatalf("over-limit revokes must be skipped while grants proceed: %+v assigned=%d", r, len(f.assigned))
	}
}

func TestReconcileContinuesPastFailures(t *testing.T) {
	f := newFake()
	f.failGrant[asg("1", "acme", "admin").Key()] = true
	r, err := Reconcile(context.Background(), f, State{Tenants: []string{"acme"}, Assignments: []Assignment{asg("1", "acme", "admin"), asg("2", "acme", "admin")}}, Options{Apply: true})
	if err == nil || len(r.Errors) != 1 || len(r.Granted) != 1 {
		t.Fatalf("one failure must not block the rest: err=%v %+v", err, r)
	}
}
