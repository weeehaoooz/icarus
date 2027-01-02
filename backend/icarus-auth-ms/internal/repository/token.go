package repository

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"icarus-auth-ms/internal/models"
	"time"
)

// HashRefreshToken returns the stored form of a refresh token: hex SHA-256.
// Refresh tokens are random and high-entropy, so a plain hash is enough; the
// plaintext is only ever returned to the client (Security WP6, F12). Every
// function in this file takes the plaintext and hashes it, so callers don't.
func HashRefreshToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// StoreRefreshToken inserts a new refresh token for the system scope in a new family.
func (r *SQLRepository) StoreRefreshToken(token string, userID int64, expiresAt time.Time) error {
	return r.StoreScopedRefreshToken(token, userID, expiresAt, "", "")
}

// StoreScopedRefreshToken inserts a refresh token that remembers the tenant and
// module it was issued for, starting a new rotation family (Phase 2 WP4, RFC 9700).
func (r *SQLRepository) StoreScopedRefreshToken(token string, userID int64, expiresAt time.Time, tenantID, moduleCode string) error {
	return r.StoreScopedRefreshTokenInFamily(token, userID, expiresAt, tenantID, moduleCode, NewPublicID())
}

// StoreScopedRefreshTokenInFamily inserts a refresh token bound to an existing
// rotation family so replaying any rotated token revokes the entire family.
func (r *SQLRepository) StoreScopedRefreshTokenInFamily(token string, userID int64, expiresAt time.Time, tenantID, moduleCode, familyID string) error {
	if familyID == "" {
		familyID = NewPublicID()
	}
	token = HashRefreshToken(token)
	if r.driver == "postgres" {
		_, err := r.db.Exec(`INSERT INTO refresh_tokens (token, user_id, expires_at, tenant_id, module_code, family_id) VALUES ($1, $2, $3, $4, $5, $6)`,
			token, userID, expiresAt, tenantID, moduleCode, familyID)
		return err
	}
	_, err := r.db.Exec(`INSERT INTO refresh_tokens (token, user_id, expires_at, tenant_id, module_code, family_id) VALUES (?, ?, ?, ?, ?, ?)`,
		token, userID, expiresAt.Format(time.RFC3339), tenantID, moduleCode, familyID)
	return err
}

// GetRefreshToken retrieves a refresh token by its plaintext. The returned Token field is the hash.
func (r *SQLRepository) GetRefreshToken(token string) (*models.RefreshToken, error) {
	token = HashRefreshToken(token)
	var t models.RefreshToken
	if r.driver == "postgres" {
		var usedAt sql.NullTime
		row := r.db.QueryRow(`SELECT token, user_id, expires_at, created_at, tenant_id, module_code, family_id, used_at FROM refresh_tokens WHERE token = $1`, token)
		err := row.Scan(&t.Token, &t.UserID, &t.ExpiresAt, &t.CreatedAt, &t.TenantID, &t.ModuleCode, &t.FamilyID, &usedAt)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, errors.New("refresh token not found")
			}
			return nil, err
		}
		if usedAt.Valid {
			ts := usedAt.Time
			t.UsedAt = &ts
		}
		return &t, nil
	}

	row := r.db.QueryRow(`SELECT token, user_id, expires_at, created_at, tenant_id, module_code, family_id, used_at FROM refresh_tokens WHERE token = ?`, token)

	var expiresAtStr, createdAtStr string
	var usedAtStr sql.NullString
	err := row.Scan(&t.Token, &t.UserID, &expiresAtStr, &createdAtStr, &t.TenantID, &t.ModuleCode, &t.FamilyID, &usedAtStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("refresh token not found")
		}
		return nil, err
	}

	t.ExpiresAt, err = time.Parse(time.RFC3339, expiresAtStr)
	if err != nil {
		t.ExpiresAt, err = parseTime(expiresAtStr)
		if err != nil {
			return nil, err
		}
	}

	t.CreatedAt, err = parseTime(createdAtStr)
	if err != nil {
		t.CreatedAt = time.Now()
	}

	if usedAtStr.Valid && usedAtStr.String != "" {
		if ts, err := parseTime(usedAtStr.String); err == nil {
			t.UsedAt = &ts
		}
	}

	return &t, nil
}

// MarkRefreshTokenUsed atomically marks an unused refresh token as rotated.
// Returns (true, nil) if this call marked it, or (false, nil) if it was already
// used (concurrent replay race).
func (r *SQLRepository) MarkRefreshTokenUsed(token string) (bool, error) {
	token = HashRefreshToken(token)
	now := time.Now().UTC()
	var (
		res sql.Result
		err error
	)
	if r.driver == "postgres" {
		res, err = r.db.Exec(`UPDATE refresh_tokens SET used_at = $1 WHERE token = $2 AND used_at IS NULL`, now, token)
	} else {
		res, err = r.db.Exec(`UPDATE refresh_tokens SET used_at = ? WHERE token = ? AND used_at IS NULL`, now.Format(time.RFC3339), token)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// DeleteRefreshTokenFamily revokes every refresh token sharing familyID (RFC 9700).
func (r *SQLRepository) DeleteRefreshTokenFamily(familyID string) error {
	if familyID == "" {
		return nil
	}
	if r.driver == "postgres" {
		_, err := r.db.Exec(`DELETE FROM refresh_tokens WHERE family_id = $1`, familyID)
		return err
	}
	_, err := r.db.Exec(`DELETE FROM refresh_tokens WHERE family_id = ?`, familyID)
	return err
}

// DeleteRefreshToken deletes a refresh token.
func (r *SQLRepository) DeleteRefreshToken(token string) error {
	token = HashRefreshToken(token)
	if r.driver == "postgres" {
		_, err := r.db.Exec(`DELETE FROM refresh_tokens WHERE token = $1`, token)
		return err
	}
	_, err := r.db.Exec(`DELETE FROM refresh_tokens WHERE token = ?`, token)
	return err
}

// DeleteUserRefreshTokens deletes all refresh tokens belonging to a specific user.
func (r *SQLRepository) DeleteUserRefreshTokens(userID int64) error {
	if r.driver == "postgres" {
		_, err := r.db.Exec(`DELETE FROM refresh_tokens WHERE user_id = $1`, userID)
		return err
	}
	_, err := r.db.Exec(`DELETE FROM refresh_tokens WHERE user_id = ?`, userID)
	return err
}
