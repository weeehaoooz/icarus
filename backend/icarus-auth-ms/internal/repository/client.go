package repository

import (
	"icarus-auth-ms/internal/models"
	"database/sql"
	"errors"
	"time"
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
	query := `INSERT INTO clients (client_id, public_key) VALUES (?, ?)`
	if r.driver == "postgres" {
		query = `INSERT INTO clients (client_id, public_key) VALUES ($1, $2)`
	}
	_, err := r.db.Exec(query, clientID, publicKey)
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

// GetClientByID retrieves a client.
func (r *SQLRepository) GetClientByID(clientID string) (*models.Client, error) {
	var c models.Client
	if r.driver == "postgres" {
		row := r.db.QueryRow(`SELECT client_id, public_key, created_at FROM clients WHERE client_id = $1`, clientID)
		err := row.Scan(&c.ClientID, &c.PublicKey, &c.CreatedAt)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, errors.New("client not found")
			}
			return nil, err
		}
		return &c, nil
	}

	row := r.db.QueryRow(`SELECT client_id, public_key, created_at FROM clients WHERE client_id = ?`, clientID)

	var createdAtStr string
	err := row.Scan(&c.ClientID, &c.PublicKey, &createdAtStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("client not found")
		}
		return nil, err
	}

	c.CreatedAt, err = parseTime(createdAtStr)
	if err != nil {
		c.CreatedAt = time.Now()
	}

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
