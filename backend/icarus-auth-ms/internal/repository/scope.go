package repository

// Phase 2 WP4: tenant-scoped login, several roles per (user, tenant, module), and
// role IDs (namespaced "<module>:<name>") as the role format in tokens.

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ErrAmbiguousRole is returned when a role is referenced by a name that more than
// one global role carries; callers must pass the role ID instead.
var ErrAmbiguousRole = errors.New("role name is ambiguous; use the role id")

// ErrRoleNotFound is returned when a role reference matches no role.
var ErrRoleNotFound = errors.New("role not found")

// rebind turns ? placeholders into $1..$n for postgres. Only for queries with no
// literal '?' in them.
func (r *SQLRepository) rebind(q string) string {
	if r.driver != "postgres" {
		return q
	}
	var b strings.Builder
	n := 0
	for _, c := range q {
		if c == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

type rowQueryer interface {
	QueryRow(query string, args ...interface{}) *sql.Row
	Query(query string, args ...interface{}) (*sql.Rows, error)
}

// resolveRoleRef maps a role reference to (role id, module id). A reference is a
// role ID first; otherwise the name of exactly one global (tenant_id IS NULL) role.
func (r *SQLRepository) resolveRoleRef(q rowQueryer, ref string) (string, string, error) {
	var id, module string
	err := q.QueryRow(r.rebind(`SELECT id, module_id FROM roles WHERE id = ?`), ref).Scan(&id, &module)
	if err == nil {
		return id, module, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	rows, err := q.Query(r.rebind(`SELECT id, module_id FROM roles WHERE name = ? AND tenant_id IS NULL`), ref)
	if err != nil {
		return "", "", err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		if err := rows.Scan(&id, &module); err != nil {
			return "", "", err
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return "", "", err
	}
	switch n {
	case 0:
		return "", "", ErrRoleNotFound
	case 1:
		return id, module, nil
	default:
		return "", "", ErrAmbiguousRole
	}
}

// ResolveRoleRef is resolveRoleRef on the database (for handlers and internal routes).
func (r *SQLRepository) ResolveRoleRef(ref string) (string, error) {
	id, _, err := r.resolveRoleRef(r.db, ref)
	return id, err
}

// ResolvedRole is one answer of ResolveRoleRefs.
type ResolvedRole struct {
	Ref  string `json:"ref"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ResolveRoleRefs resolves several references; unknown and ambiguous ones are left out.
func (r *SQLRepository) ResolveRoleRefs(refs []string) ([]ResolvedRole, error) {
	out := []ResolvedRole{}
	for _, ref := range refs {
		id, err := r.ResolveRoleRef(ref)
		if errors.Is(err, ErrRoleNotFound) || errors.Is(err, ErrAmbiguousRole) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var name string
		if err := r.db.QueryRow(r.rebind(`SELECT name FROM roles WHERE id = ?`), id).Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, ResolvedRole{Ref: ref, ID: id, Name: name})
	}
	return out, nil
}

// assignableRoleTx resolves a role reference for assignment. An unknown reference
// creates a legacy role under icarus-auth-ms with id "icarus-auth-ms:<ref>", as
// before WP4; an ambiguous name is an error.
func (r *SQLRepository) assignableRoleTx(tx *sql.Tx, ref string) (string, string, error) {
	id, module, err := r.resolveRoleRef(tx, ref)
	if err == nil {
		return id, module, nil
	}
	if !errors.Is(err, ErrRoleNotFound) {
		return "", "", err
	}
	id, module = "icarus-auth-ms:"+ref, "icarus-auth-ms"
	_, err = tx.Exec(r.rebind(`INSERT INTO roles (id, module_id, name, description) VALUES (?, ?, ?, ?)`), id, module, ref, "Auto-created legacy role")
	return id, module, err
}

// EnsureGlobalRole creates a global role with exactly this id if it doesn't exist
// (used for the service roles, whose ids the gates check).
func (r *SQLRepository) EnsureGlobalRole(id, moduleID, name, description string) error {
	q := `INSERT INTO roles (id, module_id, name, description, is_system_role) VALUES (?, ?, ?, ?, 1) ON CONFLICT (id) DO NOTHING`
	_, err := r.db.Exec(r.rebind(q), id, moduleID, name, description)
	return err
}

// GetResolvedUserRolesAndPermissions resolves every role the user holds in a
// tenant (by id or code), optionally narrowed to one module (by code; "" = all
// modules of the tenant), through the role hierarchy. It returns role IDs, the
// token role format since Phase 2 WP4, and the permissions they grant.
func (r *SQLRepository) GetResolvedUserRolesAndPermissions(userID int64, tenantIDOrCode, moduleCode string) ([]string, []string, error) {
	q := `
		SELECT DISTINCT utmr.role_id
		FROM user_tenant_module_roles utmr
		JOIN modules m ON utmr.module_id = m.id
		JOIN tenants t ON utmr.tenant_id = t.id
		WHERE utmr.user_id = ? AND (t.id = ? OR t.code = ?)`
	args := []interface{}{userID, tenantIDOrCode, tenantIDOrCode}
	if moduleCode != "" {
		q += ` AND m.code = ?`
		args = append(args, moduleCode)
	}
	rows, err := r.db.Query(r.rebind(q), args...)
	if err != nil {
		return nil, nil, err
	}
	var direct []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, nil, err
		}
		direct = append(direct, id)
	}
	rows.Close()
	if len(direct) == 0 {
		return []string{}, []string{}, nil
	}
	hierarchy, err := r.GetRoleHierarchy()
	if err != nil {
		return nil, nil, err
	}
	roleIDs := resolveRoles(direct, hierarchy)
	permissions, err := r.GetPermissionsForRoles(roleIDs)
	if err != nil {
		return nil, nil, err
	}
	if roleIDs == nil {
		roleIDs = []string{}
	}
	return roleIDs, permissions, nil
}

// UserHasTenantModuleAssignment reports whether the user holds any role in the
// tenant (id or code) and, if moduleCode is set, in that module (by code). This is
// the membership check for minting tenant-scoped tokens (Security WP1 F3, WP4 login).
func (r *SQLRepository) UserHasTenantModuleAssignment(userID int64, tenantIDOrCode, moduleCode string) (bool, error) {
	q := `
		SELECT COUNT(*)
		FROM user_tenant_module_roles utmr
		JOIN modules m ON utmr.module_id = m.id
		JOIN tenants t ON utmr.tenant_id = t.id
		WHERE utmr.user_id = ? AND (t.id = ? OR t.code = ?)`
	args := []interface{}{userID, tenantIDOrCode, tenantIDOrCode}
	if moduleCode != "" {
		q += ` AND m.code = ?`
		args = append(args, moduleCode)
	}
	var n int
	if err := r.db.QueryRow(r.rebind(q), args...).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// TenantID returns the canonical id of a tenant given its id or code.
func (r *SQLRepository) TenantID(tenantIDOrCode string) (string, error) {
	var id string
	err := r.db.QueryRow(r.rebind(`SELECT id FROM tenants WHERE id = ? OR code = ? LIMIT 1`), tenantIDOrCode, tenantIDOrCode).Scan(&id)
	return id, err
}

// GetClientRoleIDs returns the role IDs a client holds: its token roles.
func (r *SQLRepository) GetClientRoleIDs(clientID string) ([]string, error) {
	rows, err := r.db.Query(r.rebind(`SELECT DISTINCT role_id FROM client_tenant_module_roles WHERE client_id = ?`), clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
