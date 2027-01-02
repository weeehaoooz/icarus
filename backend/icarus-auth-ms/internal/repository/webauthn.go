package repository

import (
	"database/sql"
	"errors"
	"time"

	"icarus-auth-ms/internal/models"
)

// SaveWebAuthnSession stores a single-use WebAuthn ceremony session.
func (r *SQLRepository) SaveWebAuthnSession(id string, userID int64, kind, sessionJSON string, expiresAt time.Time) error {
	idHash := HashOpaqueToken(id)
	if r.driver == "postgres" {
		_, err := r.db.Exec(
			`INSERT INTO webauthn_sessions (id, user_id, kind, session_json, expires_at) VALUES ($1, $2, $3, $4, $5)`,
			idHash, userID, kind, sessionJSON, expiresAt.UTC(),
		)
		return err
	}
	_, err := r.db.Exec(
		`INSERT INTO webauthn_sessions (id, user_id, kind, session_json, expires_at) VALUES (?, ?, ?, ?, ?)`,
		idHash, userID, kind, sessionJSON, expiresAt.UTC().Format(time.RFC3339),
	)
	return err
}

// ConsumeWebAuthnSession fetches and deletes a single-use WebAuthn session,
// rejecting expired or mismatched-kind sessions.
func (r *SQLRepository) ConsumeWebAuthnSession(id, kind string) (int64, string, error) {
	idHash := HashOpaqueToken(id)
	now := time.Now().UTC()
	var userID int64
	var sessionJSON string
	if r.driver == "postgres" {
		var exp time.Time
		err := r.db.QueryRow(
			`SELECT user_id, session_json, expires_at FROM webauthn_sessions WHERE id = $1 AND kind = $2`,
			idHash, kind,
		).Scan(&userID, &sessionJSON, &exp)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return 0, "", errors.New("webauthn session not found")
			}
			return 0, "", err
		}
		_, _ = r.db.Exec(`DELETE FROM webauthn_sessions WHERE id = $1`, idHash)
		if now.After(exp) {
			return 0, "", errors.New("webauthn session expired")
		}
		return userID, sessionJSON, nil
	}

	var expStr string
	err := r.db.QueryRow(
		`SELECT user_id, session_json, expires_at FROM webauthn_sessions WHERE id = ? AND kind = ?`,
		idHash, kind,
	).Scan(&userID, &sessionJSON, &expStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, "", errors.New("webauthn session not found")
		}
		return 0, "", err
	}
	_, _ = r.db.Exec(`DELETE FROM webauthn_sessions WHERE id = ?`, idHash)
	if exp, err := parseTime(expStr); err == nil && now.After(exp) {
		return 0, "", errors.New("webauthn session expired")
	}
	return userID, sessionJSON, nil
}

// CreateWebAuthnCredential persists a newly attested passkey credential.
func (r *SQLRepository) CreateWebAuthnCredential(userID int64, credID, name, credJSON string, signCount uint32) error {
	if name == "" {
		name = "Passkey"
	}
	if r.driver == "postgres" {
		_, err := r.db.Exec(
			`INSERT INTO user_webauthn_credentials (id, user_id, name, credential_json, sign_count) VALUES ($1, $2, $3, $4, $5)`,
			credID, userID, name, credJSON, signCount,
		)
		return err
	}
	_, err := r.db.Exec(
		`INSERT INTO user_webauthn_credentials (id, user_id, name, credential_json, sign_count) VALUES (?, ?, ?, ?, ?)`,
		credID, userID, name, credJSON, signCount,
	)
	return err
}

// ListWebAuthnCredentials returns all passkeys registered to userID.
func (r *SQLRepository) ListWebAuthnCredentials(userID int64) ([]models.WebAuthnCredential, error) {
	q := `SELECT id, user_id, name, credential_json, sign_count, created_at, last_used_at FROM user_webauthn_credentials WHERE user_id = ? ORDER BY created_at ASC`
	if r.driver == "postgres" {
		q = `SELECT id, user_id, name, credential_json, sign_count, created_at, last_used_at FROM user_webauthn_credentials WHERE user_id = $1 ORDER BY created_at ASC`
	}
	rows, err := r.db.Query(q, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []models.WebAuthnCredential
	for rows.Next() {
		var c models.WebAuthnCredential
		if r.driver == "postgres" {
			var lastUsed sql.NullTime
			if err := rows.Scan(&c.ID, &c.UserID, &c.Name, &c.CredentialJSON, &c.SignCount, &c.CreatedAt, &lastUsed); err != nil {
				return nil, err
			}
			if lastUsed.Valid {
				ts := lastUsed.Time
				c.LastUsedAt = &ts
			}
		} else {
			var createdStr string
			var lastUsedStr sql.NullString
			if err := rows.Scan(&c.ID, &c.UserID, &c.Name, &c.CredentialJSON, &c.SignCount, &createdStr, &lastUsedStr); err != nil {
				return nil, err
			}
			if ts, err := parseTime(createdStr); err == nil {
				c.CreatedAt = ts
			}
			if lastUsedStr.Valid && lastUsedStr.String != "" {
				if ts, err := parseTime(lastUsedStr.String); err == nil {
					c.LastUsedAt = &ts
				}
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateWebAuthnCredentialSignCount updates sign_count, JSON blob, and last_used_at.
func (r *SQLRepository) UpdateWebAuthnCredentialSignCount(credID string, signCount uint32, credJSON string) error {
	now := time.Now().UTC()
	if r.driver == "postgres" {
		_, err := r.db.Exec(
			`UPDATE user_webauthn_credentials SET sign_count = $1, credential_json = $2, last_used_at = $3 WHERE id = $4`,
			signCount, credJSON, now, credID,
		)
		return err
	}
	_, err := r.db.Exec(
		`UPDATE user_webauthn_credentials SET sign_count = ?, credential_json = ?, last_used_at = ? WHERE id = ?`,
		signCount, credJSON, now.Format(time.RFC3339), credID,
	)
	return err
}

// DeleteWebAuthnCredential removes a passkey owned by userID.
func (r *SQLRepository) DeleteWebAuthnCredential(userID int64, credID string) error {
	var (
		res sql.Result
		err error
	)
	if r.driver == "postgres" {
		res, err = r.db.Exec(`DELETE FROM user_webauthn_credentials WHERE id = $1 AND user_id = $2`, credID, userID)
	} else {
		res, err = r.db.Exec(`DELETE FROM user_webauthn_credentials WHERE id = ? AND user_id = ?`, credID, userID)
	}
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return errors.New("passkey not found")
	}
	return nil
}
