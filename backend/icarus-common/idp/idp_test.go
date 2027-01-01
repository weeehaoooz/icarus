package idp

import (
	"context"
	"errors"
	"testing"
	"time"
)

func a(u, t, r string) Assignment { return Assignment{UserID: u, Tenant: t, Module: "m", Role: r} }

func TestDiff(t *testing.T) {
	d := Diff(
		[]Assignment{a("1", "acme", "admin"), a("2", "acme", "viewer")},
		[]Assignment{a("1", "acme", "admin"), a("3", "acme", "admin")},
	)
	if len(d.Missing) != 1 || d.Missing[0].UserID != "2" {
		t.Fatalf("missing = %+v", d.Missing)
	}
	if len(d.Unexpected) != 1 || d.Unexpected[0].UserID != "3" {
		t.Fatalf("unexpected = %+v", d.Unexpected)
	}
	if !Diff([]Assignment{a("1", "x", "y")}, []Assignment{a("1", "x", "y")}).Empty() {
		t.Fatal("identical sets must not drift")
	}
}

type flaky struct {
	Provider
	fails, calls int
}

func (f *flaky) Grant(context.Context, Assignment) error {
	f.calls++
	if f.calls <= f.fails {
		return errors.New("boom")
	}
	return nil
}

func TestApplyWithRetry(t *testing.T) {
	f := &flaky{fails: 2}
	in := Intent{Op: OpGrant, Assignment: a("1", "acme", "admin")}
	if err := ApplyWithRetry(context.Background(), f, in, 3, time.Millisecond); err != nil || f.calls != 3 {
		t.Fatalf("err=%v calls=%d", err, f.calls)
	}
	f = &flaky{fails: 5}
	if err := ApplyWithRetry(context.Background(), f, in, 2, time.Millisecond); err == nil {
		t.Fatal("expected failure after attempts exhausted")
	}
	if err := Apply(context.Background(), f, Intent{Op: "nope"}); err == nil {
		t.Fatal("unknown op must error")
	}
}
