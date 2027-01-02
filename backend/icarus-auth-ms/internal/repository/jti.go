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
