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

// StoreRefreshToken inserts a new refresh token for the system scope.
func (r *SQLRepository) StoreRefreshToken(token string, userID int64, expiresAt time.Time) error {
	return r.StoreScopedRefreshToken(token, userID, expiresAt, "", "")
}

// StoreScopedRefreshToken inserts a refresh token that remembers the tenant and
// module it was issued for, so refresh keeps the login scope (Phase 2 WP4).
func (r *SQLRepository) StoreScopedRefreshToken(token string, userID int64, expiresAt time.Time, tenantID, moduleCode string) error {
	token = HashRefreshToken(token)
	if r.driver == "postgres" {
		_, err := r.db.Exec(`INSERT INTO refresh_tokens (token, user_id, expires_at, tenant_id, module_code) VALUES ($1, $2, $3, $4, $5)`,
			token, userID, expiresAt, tenantID, moduleCode)
		return err
	}
	_, err := r.db.Exec(`INSERT INTO refresh_tokens (token, user_id, expires_at, tenant_id, module_code) VALUES (?, ?, ?, ?, ?)`,
		token, userID, expiresAt.Format(time.RFC3339), tenantID, moduleCode)
	return err
}

// GetRefreshToken retrieves a refresh token by its plaintext. The returned Token field is the hash.
func (r *SQLRepository) GetRefreshToken(token string) (*models.RefreshToken, error) {
	token = HashRefreshToken(token)
	var t models.RefreshToken
	if r.driver == "postgres" {
		row := r.db.QueryRow(`SELECT token, user_id, expires_at, created_at, tenant_id, module_code FROM refresh_tokens WHERE token = $1`, token)
		err := row.Scan(&t.Token, &t.UserID, &t.ExpiresAt, &t.CreatedAt, &t.TenantID, &t.ModuleCode)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, errors.New("refresh token not found")
			}
			return nil, err
		}
		return &t, nil
	}

	row := r.db.QueryRow(`SELECT token, user_id, expires_at, created_at, tenant_id, module_code FROM refresh_tokens WHERE token = ?`, token)

	var expiresAtStr, createdAtStr string
	err := row.Scan(&t.Token, &t.UserID, &expiresAtStr, &createdAtStr, &t.TenantID, &t.ModuleCode)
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

	return &t, nil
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
