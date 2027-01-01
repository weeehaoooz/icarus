// Command idpspike drives the Keycloak adapter for the identity-provider spike.
//
//	idpspike grant|revoke <username> <tenant> <module> <role>
//	idpspike list <module>...
//	idpspike sync <state.json> [--apply] [--max-revokes N] [--force] <module>...
//	    state.json: {"tenants":["acme"],"users":[{"id","username","email","first_name","last_name","enabled"}],
//	                 "assignments":[{"user_id","tenant","module","role"}]}; dry run unless --apply
//	idpspike drift <desired.json> <module>...     (desired.json: [{"user":"alice","tenant":"acme","module":"icarus-auth-ms","role":"admin"}])
//
// Env: KC_URL (default http://localhost:8180), KC_REALM (icarus), KC_CLIENT_ID (icarus-adapter), KC_CLIENT_SECRET (required).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"icarus-common/idp"
	"icarus-common/idp/keycloak"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	if len(os.Args) < 2 || os.Getenv("KC_CLIENT_SECRET") == "" {
		fmt.Fprintln(os.Stderr, "usage: idpspike grant|revoke <user> <tenant> <module> <role> | list <module>... | drift <desired.json> <module>...  (needs KC_CLIENT_SECRET)")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	kc := keycloak.New(keycloak.Config{
		BaseURL: env("KC_URL", "http://localhost:8180"), Realm: env("KC_REALM", "icarus"),
		ClientID: env("KC_CLIENT_ID", "icarus-adapter"), ClientSecret: os.Getenv("KC_CLIENT_SECRET"),
		ScopeClients: []string{"icarus-console"},
	})
	args := os.Args[2:]
	switch os.Args[1] {
	case "grant", "revoke":
		if len(args) != 4 {
			fail("need <user> <tenant> <module> <role>")
		}
		uid, err := kc.LookupUser(ctx, args[0])
		check(err)
		in := idp.Intent{Op: idp.Op(os.Args[1]), Assignment: idp.Assignment{UserID: uid, Tenant: args[1], Module: args[2], Role: args[3]}}
		check(idp.ApplyWithRetry(ctx, kc, in, 3, 500*time.Millisecond))
		fmt.Println("ok", in.Op, args[0], args[1], args[2], args[3])
	case "list":
		as, err := kc.ListAssignments(ctx, args)
		check(err)
		print(as)
	case "sync":
		var state idp.State
		opts := idp.Options{}
		var files []string
		for i := 0; i < len(args); i++ {
			switch args[i] {
			case "--apply":
				opts.Apply = true
			case "--force":
				opts.Force = true
			case "--max-revokes":
				i++
				fmt.Sscan(args[i], &opts.MaxRevokes)
			default:
				files = append(files, args[i])
			}
		}
		if len(files) < 2 {
			fail("need <state.json> <module>...")
		}
		raw, err := os.ReadFile(files[0])
		check(err)
		check(json.Unmarshal(raw, &state))
		opts.Modules = files[1:]
		rep, err := idp.Reconcile(ctx, kc, state, opts)
		print(rep)
		check(err)
	case "drift":
		if len(args) < 2 {
			fail("need <desired.json> <module>...")
		}
		raw, err := os.ReadFile(args[0])
		check(err)
		var want []struct{ User, Tenant, Module, Role string }
		check(json.Unmarshal(raw, &want))
		var desired []idp.Assignment
		for _, w := range want {
			uid, err := kc.LookupUser(ctx, w.User)
			check(err)
			desired = append(desired, idp.Assignment{UserID: uid, Tenant: w.Tenant, Module: w.Module, Role: w.Role})
		}
		actual, err := kc.ListAssignments(ctx, args[1:])
		check(err)
		d := idp.Diff(desired, actual)
		print(d)
		if !d.Empty() {
			os.Exit(1)
		}
	default:
		fail("unknown command " + os.Args[1])
	}
}

func print(v any)   { b, _ := json.MarshalIndent(v, "", " "); fmt.Println(string(b)) }
func fail(m string) { fmt.Fprintln(os.Stderr, m); os.Exit(2) }
func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
