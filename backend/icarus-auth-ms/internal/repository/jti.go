package repository

import (
	"database/sql"
	"strings"
	"time"
)

// ClaimClientAssertionJTI atomically records a client assertion jti until expiresAt.
// Returns (true, nil) if this is the first time the jti is seen, or (false, nil) if
// it has already been used (replay). Expired entries are pruned opportunistically.
func (r *SQLRepository) ClaimClientAssertionJTI(jti, clientID string, expiresAt time.Time) (bool, error) {
	now := time.Now().UTC()
	exp := expiresAt.UTC()

	var (
		delQuery string
		insQuery string
		err      error
	)
	if r.driver == "postgres" {
		delQuery = `DELETE FROM used_client_assertion_jtis WHERE expires_at < $1`
		_, _ = r.db.Exec(delQuery, now)
		insQuery = `INSERT INTO used_client_assertion_jtis (jti, client_id, expires_at) VALUES ($1, $2, $3) ON CONFLICT (jti) DO NOTHING`
		var res sql.Result
		res, err = r.db.Exec(insQuery, jti, clientID, exp)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, err
		}
		return n == 1, nil
	}

	delQuery = `DELETE FROM used_client_assertion_jtis WHERE expires_at < ?`
	_, _ = r.db.Exec(delQuery, now.Format(time.RFC3339))
	insQuery = `INSERT OR IGNORE INTO used_client_assertion_jtis (jti, client_id, expires_at) VALUES (?, ?, ?)`
	res, err := r.db.Exec(insQuery, jti, clientID, exp.Format(time.RFC3339))
	if err != nil {
		// Handle unexpected constraint error defensively.
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return false, nil
		}
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// RevokeAccessJTI adds an access token jti to the denylist until expiresAt
// (Phase 4 WP1). Expired entries are pruned opportunistically.
func (r *SQLRepository) RevokeAccessJTI(jti string, expiresAt time.Time) error {
	if jti == "" {
		return nil
	}
	now := time.Now().UTC()
	exp := expiresAt.UTC()
	if r.driver == "postgres" {
		_, _ = r.db.Exec(`DELETE FROM revoked_access_jtis WHERE expires_at < $1`, now)
		_, err := r.db.Exec(`INSERT INTO revoked_access_jtis (jti, expires_at) VALUES ($1, $2) ON CONFLICT (jti) DO NOTHING`, jti, exp)
		return err
	}
	_, _ = r.db.Exec(`DELETE FROM revoked_access_jtis WHERE expires_at < ?`, now.Format(time.RFC3339))
	_, err := r.db.Exec(`INSERT OR IGNORE INTO revoked_access_jtis (jti, expires_at) VALUES (?, ?)`, jti, exp.Format(time.RFC3339))
	return err
}

// IsAccessJTIRevoked reports whether jti is currently present and unexpired in
// the access-token denylist.
func (r *SQLRepository) IsAccessJTIRevoked(jti string) (bool, error) {
	if jti == "" {
		return false, nil
	}
	now := time.Now().UTC()
	var count int
	var err error
	if r.driver == "postgres" {
		err = r.db.QueryRow(`SELECT COUNT(*) FROM revoked_access_jtis WHERE jti = $1 AND expires_at > $2`, jti, now).Scan(&count)
	} else {
		err = r.db.QueryRow(`SELECT COUNT(*) FROM revoked_access_jtis WHERE jti = ? AND expires_at > ?`, jti, now.Format(time.RFC3339)).Scan(&count)
	}
	if err != nil {
		return false, err
	}
	return count > 0, nil
}
