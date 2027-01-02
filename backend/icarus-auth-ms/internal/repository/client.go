package repository

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"icarus-auth-ms/internal/models"
)

// ErrClientExists is returned by CreateClient when the client_id is already registered.
var ErrClientExists = errors.New("client already exists")

// CreateClient inserts a new client. It never overwrites an existing client:
// key rotation goes through UpdateClientKey, which only admins can reach.
func (r *SQLRepository) CreateClient(clientID, publicKey string) error {
	if _, err := r.GetClientByID(clientID); err == nil {
		return ErrClientExists
	}
	if _, err := r.GetUserByUsername(clientID); err == nil {
		return ErrPrincipalNameTaken
	} else if err.Error() != "user not found" {
		return err
	}
	query := `INSERT INTO clients (public_id, client_id, public_key) VALUES (?, ?, ?)`
	if r.driver == "postgres" {
		query = `INSERT INTO clients (public_id, client_id, public_key) VALUES ($1, $2, $3)`
	}
	_, err := r.db.Exec(query, NewPublicID(), clientID, publicKey)
	return err
}

// UpdateClientKey replaces the public key of an existing client.
func (r *SQLRepository) UpdateClientKey(clientID, publicKey string) error {
	query := `UPDATE clients SET public_key = ? WHERE client_id = ?`
	if r.driver == "postgres" {
		query = `UPDATE clients SET public_key = $1 WHERE client_id = $2`
	}
	res, err := r.db.Exec(query, publicKey, clientID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return errors.New("client not found")
	}
	return nil
}

// ClientExists reports whether a client with this client_id is registered.
func (r *SQLRepository) ClientExists(clientID string) (bool, error) {
	_, err := r.GetClientByID(clientID)
	if err == nil {
		return true, nil
	}
	if err.Error() == "client not found" {
		return false, nil
	}
	return false, err
}

// GetClientByID retrieves a client by client_id.
func (r *SQLRepository) GetClientByID(clientID string) (*models.Client, error) {
	return r.getClientWhere("client_id", clientID)
}

// GetClientByPublicID retrieves a client by the public UUID carried as the token sub.
func (r *SQLRepository) GetClientByPublicID(publicID string) (*models.Client, error) {
	if publicID == "" {
		return nil, errors.New("client not found")
	}
	return r.getClientWhere("public_id", publicID)
}

// getClientWhere loads one client; col is a fixed column name, never user input.
func (r *SQLRepository) getClientWhere(col, val string) (*models.Client, error) {
	var c models.Client
	var publicIDVal sql.NullString
	var redirectURIs, postLogoutURIs, audiences, grantTypes string
	q := `SELECT public_id, client_id, public_key, created_at, redirect_uris, post_logout_redirect_uris, backchannel_logout_uri, allowed_audiences, grant_types, client_type, first_party FROM clients WHERE ` + col + ` = ?`
	var err error
	if r.driver == "postgres" {
		err = r.db.QueryRow(strings.Replace(q, "?", "$1", 1), val).Scan(
			&publicIDVal, &c.ClientID, &c.PublicKey, &c.CreatedAt,
			&redirectURIs, &postLogoutURIs, &c.BackchannelLogoutURI, &audiences, &grantTypes, &c.ClientType, &c.FirstParty,
		)
	} else {
		var createdAtStr string
		err = r.db.QueryRow(q, val).Scan(
			&publicIDVal, &c.ClientID, &c.PublicKey, &createdAtStr,
			&redirectURIs, &postLogoutURIs, &c.BackchannelLogoutURI, &audiences, &grantTypes, &c.ClientType, &c.FirstParty,
		)
		if err == nil {
			if c.CreatedAt, err = parseTime(createdAtStr); err != nil {
				c.CreatedAt, err = time.Now(), nil
			}
		}
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("client not found")
		}
		return nil, err
	}
	c.PublicID = publicIDVal.String
	c.RedirectURIs = unmarshalStringSlice(redirectURIs)
	c.PostLogoutRedirectURIs = unmarshalStringSlice(postLogoutURIs)
	c.AllowedAudiences = unmarshalStringSlice(audiences)
	c.GrantTypes = unmarshalStringSlice(grantTypes)
	return &c, nil
}

// GetClientPublicKey retrieves just the public key PEM for a client (satisfies crypto.ClientPublicKeyProvider).
func (r *SQLRepository) GetClientPublicKey(clientID string) (string, error) {
	client, err := r.GetClientByID(clientID)
	if err != nil {
		return "", err
	}
	return client.PublicKey, nil
}
