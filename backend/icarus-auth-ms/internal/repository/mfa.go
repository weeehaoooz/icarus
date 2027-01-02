package repository

import (
	"database/sql"
	"errors"
	"time"

	"icarus-auth-ms/internal/mfa"
	"icarus-auth-ms/internal/models"
)

// UpsertPendingTOTP stores or replaces a user's unverified encrypted TOTP secret.
func (r *SQLRepository) UpsertPendingTOTP(userID int64, secretCiphertext string) error {
	if r.driver == "postgres" {
		_, err := r.db.Exec(
			`INSERT INTO user_mfa_totp (user_id, secret_ciphertext, enabled, last_used_step, enabled_at)
			 VALUES ($1, $2, FALSE, 0, NULL)
			 ON CONFLICT (user_id) DO UPDATE SET secret_ciphertext = $2, enabled = FALSE, last_used_step = 0, enabled_at = NULL`,
			userID, secretCiphertext,
		)
		return err
	}
	_, err := r.db.Exec(
		`INSERT INTO user_mfa_totp (user_id, secret_ciphertext, enabled, last_used_step, enabled_at)
		 VALUES (?, ?, 0, 0, NULL)
		 ON CONFLICT (user_id) DO UPDATE SET secret_ciphertext = excluded.secret_ciphertext, enabled = 0, last_used_step = 0, enabled_at = NULL`,
		userID, secretCiphertext,
	)
	return err
}

// GetUserTOTP loads a user's TOTP row, returning (nil, nil) if not enrolled.
func (r *SQLRepository) GetUserTOTP(userID int64) (*models.UserTOTP, error) {
	var t models.UserTOTP
	if r.driver == "postgres" {
		var enabledAt sql.NullTime
		err := r.db.QueryRow(
			`SELECT user_id, secret_ciphertext, enabled, last_used_step, created_at, enabled_at FROM user_mfa_totp WHERE user_id = $1`,
			userID,
		).Scan(&t.UserID, &t.SecretCiphertext, &t.Enabled, &t.LastUsedStep, &t.CreatedAt, &enabledAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if enabledAt.Valid {
			ts := enabledAt.Time
			t.EnabledAt = &ts
		}
		return &t, nil
	}

	var createdStr string
	var enabledAtStr sql.NullString
	err := r.db.QueryRow(
		`SELECT user_id, secret_ciphertext, enabled, last_used_step, created_at, enabled_at FROM user_mfa_totp WHERE user_id = ?`,
		userID,
	).Scan(&t.UserID, &t.SecretCiphertext, &t.Enabled, &t.LastUsedStep, &createdStr, &enabledAtStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if ts, err := parseTime(createdStr); err == nil {
		t.CreatedAt = ts
	}
	if enabledAtStr.Valid && enabledAtStr.String != "" {
		if ts, err := parseTime(enabledAtStr.String); err == nil {
			t.EnabledAt = &ts
		}
	}
	return &t, nil
}

// EnableUserTOTP marks a pending TOTP enrollment active and records the verified step.
func (r *SQLRepository) EnableUserTOTP(userID, step int64) error {
	now := time.Now().UTC()
	if r.driver == "postgres" {
		_, err := r.db.Exec(
			`UPDATE user_mfa_totp SET enabled = TRUE, last_used_step = $1, enabled_at = $2 WHERE user_id = $3`,
			step, now, userID,
		)
		return err
	}
	_, err := r.db.Exec(
		`UPDATE user_mfa_totp SET enabled = 1, last_used_step = ?, enabled_at = ? WHERE user_id = ?`,
		step, now.Format(time.RFC3339), userID,
	)
	return err
}

// UpdateTOTPLastStep atomically advances last_used_step if step is strictly greater.
// Returns (false, nil) if the step was already used (replay).
func (r *SQLRepository) UpdateTOTPLastStep(userID, step int64) (bool, error) {
	var (
		res sql.Result
		err error
	)
	if r.driver == "postgres" {
		res, err = r.db.Exec(`UPDATE user_mfa_totp SET last_used_step = $1 WHERE user_id = $2 AND last_used_step < $1`, step, userID)
	} else {
		res, err = r.db.Exec(`UPDATE user_mfa_totp SET last_used_step = ? WHERE user_id = ? AND last_used_step < ?`, step, userID, step)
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

// DisableUserTOTP removes the user's TOTP secret and all recovery codes.
func (r *SQLRepository) DisableUserTOTP(userID int64) error {
	if r.driver == "postgres" {
		if _, err := r.db.Exec(`DELETE FROM user_mfa_recovery_codes WHERE user_id = $1`, userID); err != nil {
			return err
		}
		_, err := r.db.Exec(`DELETE FROM user_mfa_totp WHERE user_id = $1`, userID)
		return err
	}
	if _, err := r.db.Exec(`DELETE FROM user_mfa_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	_, err := r.db.Exec(`DELETE FROM user_mfa_totp WHERE user_id = ?`, userID)
	return err
}

// ReplaceRecoveryCodes deletes existing recovery codes for userID and stores hashes of rawCodes.
func (r *SQLRepository) ReplaceRecoveryCodes(userID int64, rawCodes []string) error {
	if r.driver == "postgres" {
		if _, err := r.db.Exec(`DELETE FROM user_mfa_recovery_codes WHERE user_id = $1`, userID); err != nil {
			return err
		}
		for _, code := range rawCodes {
			if _, err := r.db.Exec(
				`INSERT INTO user_mfa_recovery_codes (id, user_id, code_hash) VALUES ($1, $2, $3)`,
				NewPublicID(), userID, mfa.HashRecoveryCode(code),
			); err != nil {
				return err
			}
		}
		return nil
	}
	if _, err := r.db.Exec(`DELETE FROM user_mfa_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, code := range rawCodes {
		if _, err := r.db.Exec(
			`INSERT INTO user_mfa_recovery_codes (id, user_id, code_hash) VALUES (?, ?, ?)`,
			NewPublicID(), userID, mfa.HashRecoveryCode(code),
		); err != nil {
			return err
		}
	}
	return nil
}

// ConsumeRecoveryCode atomically marks a single recovery code used.
func (r *SQLRepository) ConsumeRecoveryCode(userID int64, rawCode string) (bool, error) {
	now := time.Now().UTC()
	hash := mfa.HashRecoveryCode(rawCode)
	var (
		res sql.Result
		err error
	)
	if r.driver == "postgres" {
		res, err = r.db.Exec(
			`UPDATE user_mfa_recovery_codes SET used_at = $1 WHERE user_id = $2 AND code_hash = $3 AND used_at IS NULL`,
			now, userID, hash,
		)
	} else {
		res, err = r.db.Exec(
			`UPDATE user_mfa_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
			now.Format(time.RFC3339), userID, hash,
		)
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
