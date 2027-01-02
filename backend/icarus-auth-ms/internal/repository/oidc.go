package repository

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"icarus-auth-ms/internal/models"
)

// HashOpaqueToken hashes an opaque session token or authorization code with SHA-256.
func HashOpaqueToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func marshalStringSlice(xs []string) string {
	if len(xs) == 0 {
		return "[]"
	}
	b, err := json.Marshal(xs)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func unmarshalStringSlice(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

// UpdateClientOIDCConfig updates a client's OIDC relying-party metadata.
func (r *SQLRepository) UpdateClientOIDCConfig(clientID string, cfg models.Client) error {
	redirectURIs := marshalStringSlice(cfg.RedirectURIs)
	postLogoutURIs := marshalStringSlice(cfg.PostLogoutRedirectURIs)
	audiences := cfg.AllowedAudiences
	if len(audiences) == 0 {
		audiences = []string{"icarus"}
	}
	grantTypes := cfg.GrantTypes
	if len(grantTypes) == 0 {
		grantTypes = []string{"client_credentials"}
	}
	clientType := cfg.ClientType
	if clientType != "public" {
		clientType = "confidential"
	}

	var (
		res sql.Result
		err error
	)
	if r.driver == "postgres" {
		res, err = r.db.Exec(
			`UPDATE clients SET redirect_uris=$1, post_logout_redirect_uris=$2, backchannel_logout_uri=$3, allowed_audiences=$4, grant_types=$5, client_type=$6, first_party=$7 WHERE client_id=$8`,
			redirectURIs, postLogoutURIs, cfg.BackchannelLogoutURI, marshalStringSlice(audiences), marshalStringSlice(grantTypes), clientType, cfg.FirstParty, clientID,
		)
	} else {
		res, err = r.db.Exec(
			`UPDATE clients SET redirect_uris=?, post_logout_redirect_uris=?, backchannel_logout_uri=?, allowed_audiences=?, grant_types=?, client_type=?, first_party=? WHERE client_id=?`,
			redirectURIs, postLogoutURIs, cfg.BackchannelLogoutURI, marshalStringSlice(audiences), marshalStringSlice(grantTypes), clientType, cfg.FirstParty, clientID,
		)
	}
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return errors.New("client not found")
	}
	return nil
}

// CreateIdPSession stores a new server-side IdP session; rawID is hashed before storage.
func (r *SQLRepository) CreateIdPSession(rawID string, s models.IdPSession) error {
	idHash := HashOpaqueToken(rawID)
	amr := marshalStringSlice(s.AMR)
	acr := s.ACR
	if acr == "" {
		acr = "pwd"
	}
	if r.driver == "postgres" {
		_, err := r.db.Exec(
			`INSERT INTO idp_sessions (id, user_id, tenant_id, module_code, acr, amr, auth_time, idle_expires_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			idHash, s.UserID, s.TenantID, s.ModuleCode, acr, amr, s.AuthTime.UTC(), s.IdleExpiresAt.UTC(), s.ExpiresAt.UTC(),
		)
		return err
	}
	_, err := r.db.Exec(
		`INSERT INTO idp_sessions (id, user_id, tenant_id, module_code, acr, amr, auth_time, idle_expires_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)`,
		idHash, s.UserID, s.TenantID, s.ModuleCode, acr, amr,
		s.AuthTime.UTC().Format(time.RFC3339),
		s.IdleExpiresAt.UTC().Format(time.RFC3339),
		s.ExpiresAt.UTC().Format(time.RFC3339),
	)
	return err
}

// GetIdPSession fetches an IdP session by its raw cookie value.
func (r *SQLRepository) GetIdPSession(rawID string) (*models.IdPSession, error) {
	idHash := HashOpaqueToken(rawID)
	var s models.IdPSession
	var amrRaw string
	if r.driver == "postgres" {
		err := r.db.QueryRow(
			`SELECT id, user_id, tenant_id, module_code, acr, amr, auth_time, idle_expires_at, expires_at, created_at FROM idp_sessions WHERE id=$1`,
			idHash,
		).Scan(&s.ID, &s.UserID, &s.TenantID, &s.ModuleCode, &s.ACR, &amrRaw, &s.AuthTime, &s.IdleExpiresAt, &s.ExpiresAt, &s.CreatedAt)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, errors.New("session not found")
			}
			return nil, err
		}
		s.AMR = unmarshalStringSlice(amrRaw)
		return &s, nil
	}

	var authTimeStr, idleStr, expStr, createdStr string
	err := r.db.QueryRow(
		`SELECT id, user_id, tenant_id, module_code, acr, amr, auth_time, idle_expires_at, expires_at, created_at FROM idp_sessions WHERE id=?`,
		idHash,
	).Scan(&s.ID, &s.UserID, &s.TenantID, &s.ModuleCode, &s.ACR, &amrRaw, &authTimeStr, &idleStr, &expStr, &createdStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("session not found")
		}
		return nil, err
	}
	s.AMR = unmarshalStringSlice(amrRaw)
	if t, err := parseTime(authTimeStr); err == nil {
		s.AuthTime = t
	}
	if t, err := parseTime(idleStr); err == nil {
		s.IdleExpiresAt = t
	}
	if t, err := parseTime(expStr); err == nil {
		s.ExpiresAt = t
	}
	if t, err := parseTime(createdStr); err == nil {
		s.CreatedAt = t
	}
	return &s, nil
}

// DeleteIdPSession deletes an IdP session by its raw cookie value.
func (r *SQLRepository) DeleteIdPSession(rawID string) error {
	idHash := HashOpaqueToken(rawID)
	if r.driver == "postgres" {
		_, err := r.db.Exec(`DELETE FROM idp_sessions WHERE id=$1`, idHash)
		return err
	}
	_, err := r.db.Exec(`DELETE FROM idp_sessions WHERE id=?`, idHash)
	return err
}

// DeleteUserIdPSessions revokes every IdP session belonging to userID.
func (r *SQLRepository) DeleteUserIdPSessions(userID int64) error {
	if r.driver == "postgres" {
		_, err := r.db.Exec(`DELETE FROM idp_sessions WHERE user_id=$1`, userID)
		return err
	}
	_, err := r.db.Exec(`DELETE FROM idp_sessions WHERE user_id=?`, userID)
	return err
}

// CreateOIDCAuthRequest stores a pending /authorize request.
func (r *SQLRepository) CreateOIDCAuthRequest(req models.OIDCAuthRequest) error {
	scopes := marshalStringSlice(req.Scopes)
	amr := marshalStringSlice(req.AMR)
	if r.driver == "postgres" {
		_, err := r.db.Exec(
			`INSERT INTO oidc_auth_requests (id, client_id, redirect_uri, response_type, scopes, state, nonce, code_challenge, code_challenge_method, tenant_id, module_code, acr, amr, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			req.ID, req.ClientID, req.RedirectURI, req.ResponseType, scopes, req.State, req.Nonce, req.CodeChallenge, req.CodeChallengeMethod, req.TenantID, req.ModuleCode, req.ACR, amr, req.ExpiresAt.UTC(),
		)
		return err
	}
	_, err := r.db.Exec(
		`INSERT INTO oidc_auth_requests (id, client_id, redirect_uri, response_type, scopes, state, nonce, code_challenge, code_challenge_method, tenant_id, module_code, acr, amr, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		req.ID, req.ClientID, req.RedirectURI, req.ResponseType, scopes, req.State, req.Nonce, req.CodeChallenge, req.CodeChallengeMethod, req.TenantID, req.ModuleCode, req.ACR, amr, req.ExpiresAt.UTC().Format(time.RFC3339),
	)
	return err
}

// GetOIDCAuthRequest fetches a pending /authorize request by id.
func (r *SQLRepository) GetOIDCAuthRequest(id string) (*models.OIDCAuthRequest, error) {
	return r.getOIDCAuthRequestWhere("id", id)
}

// SaveOIDCAuthCode marks an auth request done and stores the hashed single-use code.
func (r *SQLRepository) SaveOIDCAuthCode(id string, userID int64, tenantID, moduleCode, rawCode string, authTime, codeExpiresAt time.Time) error {
	return r.SaveOIDCAuthCodeWithAMR(id, userID, tenantID, moduleCode, rawCode, "pwd", []string{"pwd"}, authTime, codeExpiresAt)
}

// SaveOIDCAuthCodeWithAMR marks an auth request done, records acr/amr claims,
// and stores the hashed single-use code.
func (r *SQLRepository) SaveOIDCAuthCodeWithAMR(id string, userID int64, tenantID, moduleCode, rawCode, acr string, amr []string, authTime, codeExpiresAt time.Time) error {
	codeHash := HashOpaqueToken(rawCode)
	if acr == "" {
		acr = "pwd"
	}
	if len(amr) == 0 {
		amr = []string{"pwd"}
	}
	amrJSON := marshalStringSlice(amr)
	if r.driver == "postgres" {
		_, err := r.db.Exec(
			`UPDATE oidc_auth_requests SET user_id=$1, tenant_id=$2, module_code=$3, acr=$4, amr=$5, auth_time=$6, done=TRUE, code_hash=$7, code_expires_at=$8 WHERE id=$9`,
			userID, tenantID, moduleCode, acr, amrJSON, authTime.UTC(), codeHash, codeExpiresAt.UTC(), id,
		)
		return err
	}
	_, err := r.db.Exec(
		`UPDATE oidc_auth_requests SET user_id=?, tenant_id=?, module_code=?, acr=?, amr=?, auth_time=?, done=1, code_hash=?, code_expires_at=? WHERE id=?`,
		userID, tenantID, moduleCode, acr, amrJSON, authTime.UTC().Format(time.RFC3339), codeHash, codeExpiresAt.UTC().Format(time.RFC3339), id,
	)
	return err
}

// ConsumeOIDCAuthCode atomically marks a single-use authorization code used and
// returns the associated auth request. Returns an error if missing, expired, or reused.
func (r *SQLRepository) ConsumeOIDCAuthCode(rawCode string) (*models.OIDCAuthRequest, error) {
	codeHash := HashOpaqueToken(rawCode)
	now := time.Now().UTC()
	var (
		res sql.Result
		err error
	)
	if r.driver == "postgres" {
		res, err = r.db.Exec(
			`UPDATE oidc_auth_requests SET code_used_at=$1 WHERE code_hash=$2 AND code_used_at IS NULL AND code_expires_at > $3`,
			now, codeHash, now,
		)
	} else {
		res, err = r.db.Exec(
			`UPDATE oidc_auth_requests SET code_used_at=? WHERE code_hash=? AND code_used_at IS NULL AND code_expires_at > ?`,
			now.Format(time.RFC3339), codeHash, now.Format(time.RFC3339),
		)
	}
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n != 1 {
		return nil, errors.New("authorization code invalid, expired, or already used")
	}
	return r.getOIDCAuthRequestWhere("code_hash", codeHash)
}

func (r *SQLRepository) getOIDCAuthRequestWhere(col, val string) (*models.OIDCAuthRequest, error) {
	var (
		req    models.OIDCAuthRequest
		scopes string
		amrRaw string
		userID sql.NullInt64
	)
	if r.driver == "postgres" {
		var at, ce, cu sql.NullTime
		var exp, created time.Time
		err := r.db.QueryRow(
			`SELECT id, client_id, redirect_uri, response_type, scopes, state, nonce, code_challenge, code_challenge_method, tenant_id, module_code, user_id, acr, amr, auth_time, done, code_hash, code_expires_at, code_used_at, expires_at, created_at FROM oidc_auth_requests WHERE `+col+`=$1`,
			val,
		).Scan(&req.ID, &req.ClientID, &req.RedirectURI, &req.ResponseType, &scopes, &req.State, &req.Nonce, &req.CodeChallenge, &req.CodeChallengeMethod, &req.TenantID, &req.ModuleCode, &userID, &req.ACR, &amrRaw, &at, &req.Done, &req.CodeHash, &ce, &cu, &exp, &created)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, errors.New("auth request not found")
			}
			return nil, err
		}
		if at.Valid {
			t := at.Time
			req.AuthTime = &t
		}
		if ce.Valid {
			t := ce.Time
			req.CodeExpiresAt = &t
		}
		if cu.Valid {
			t := cu.Time
			req.CodeUsedAt = &t
		}
		req.ExpiresAt = exp
		req.CreatedAt = created
	} else {
		var at, ce, cu sql.NullString
		var expStr, createdStr string
		err := r.db.QueryRow(
			`SELECT id, client_id, redirect_uri, response_type, scopes, state, nonce, code_challenge, code_challenge_method, tenant_id, module_code, user_id, acr, amr, auth_time, done, code_hash, code_expires_at, code_used_at, expires_at, created_at FROM oidc_auth_requests WHERE `+col+`=?`,
			val,
		).Scan(&req.ID, &req.ClientID, &req.RedirectURI, &req.ResponseType, &scopes, &req.State, &req.Nonce, &req.CodeChallenge, &req.CodeChallengeMethod, &req.TenantID, &req.ModuleCode, &userID, &req.ACR, &amrRaw, &at, &req.Done, &req.CodeHash, &ce, &cu, &expStr, &createdStr)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, errors.New("auth request not found")
			}
			return nil, err
		}
		if at.Valid && at.String != "" {
			if t, err := parseTime(at.String); err == nil {
				req.AuthTime = &t
			}
		}
		if ce.Valid && ce.String != "" {
			if t, err := parseTime(ce.String); err == nil {
				req.CodeExpiresAt = &t
			}
		}
		if cu.Valid && cu.String != "" {
			if t, err := parseTime(cu.String); err == nil {
				req.CodeUsedAt = &t
			}
		}
		if t, err := parseTime(expStr); err == nil {
			req.ExpiresAt = t
		}
		if t, err := parseTime(createdStr); err == nil {
			req.CreatedAt = t
		}
	}
	req.Scopes = unmarshalStringSlice(scopes)
	req.AMR = unmarshalStringSlice(amrRaw)
	if userID.Valid {
		req.UserID = userID.Int64
	}
	return &req, nil
}
