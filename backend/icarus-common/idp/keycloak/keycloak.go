// Package keycloak implements idp.Provider on the Keycloak Admin REST API. SPIKE.
//
// Model (see brain/decisions/icarus-identity-provider.md):
//   - tenant     -> Keycloak Organization (alias = tenant) plus a client scope "tenant-<tenant>"
//   - module     -> Keycloak client (bearer-only); roles are client roles named "<tenant>:<role>"
//   - the client scope maps only that tenant's roles, and is offered as an optional scope to the console clients
//   - a grant   -> org membership + client-role mapping on the user
package keycloak

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"icarus-common/idp"
)

type Config struct {
	BaseURL      string // e.g. http://localhost:8180
	Realm        string // icarus
	ClientID     string // service-account client, e.g. icarus-adapter
	ClientSecret string
	// ScopeClients are the clientIds that may request tenant scopes (console clients).
	ScopeClients []string
	HTTP         *http.Client
}

type Client struct {
	cfg Config
	hc  *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
}

var _ idp.Provider = (*Client)(nil)

func New(cfg Config) *Client {
	hc := cfg.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{cfg: cfg, hc: hc}
}

type httpError struct {
	Status int
	Body   string
	Method string
	Path   string
}

func (e *httpError) Error() string {
	return fmt.Sprintf("keycloak %s %s: %d %s", e.Method, e.Path, e.Status, strings.TrimSpace(e.Body))
}

func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expiry.Add(-10*time.Second)) {
		return c.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.cfg.ClientID}, "client_secret": {c.cfg.ClientSecret}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("%s/realms/%s/protocol/openid-connect/token", c.cfg.BaseURL, c.cfg.Realm), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", &httpError{resp.StatusCode, string(b), "POST", "token"}
	}
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return "", err
	}
	c.token, c.expiry = t.AccessToken, time.Now().Add(time.Duration(t.ExpiresIn)*time.Second)
	return c.token, nil
}

// do calls the Admin API. path is relative to /admin/realms/<realm>. out may be nil. Status codes in ok are success.
func (c *Client) do(ctx context.Context, method, path string, body, out any, ok ...int) (int, error) {
	tok, err := c.accessToken(ctx)
	if err != nil {
		return 0, err
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, fmt.Sprintf("%s/admin/realms/%s%s", c.cfg.BaseURL, c.cfg.Realm, path), rd)
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if out != nil && len(b) > 0 {
			return resp.StatusCode, json.Unmarshal(b, out)
		}
		return resp.StatusCode, nil
	}
	for _, s := range ok {
		if resp.StatusCode == s {
			return resp.StatusCode, nil
		}
	}
	return resp.StatusCode, &httpError{resp.StatusCode, string(b), method, path}
}

type idName struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	ClientID string `json:"clientId"`
	Alias    string `json:"alias"`
	Username string `json:"username"`
}

func (c *Client) firstID(ctx context.Context, path string, match func(idName) bool) (string, error) {
	var items []idName
	if _, err := c.do(ctx, http.MethodGet, path, nil, &items); err != nil {
		return "", err
	}
	for _, it := range items {
		if match(it) {
			return it.ID, nil
		}
	}
	return "", fmt.Errorf("keycloak: not found: %s", path)
}

func (c *Client) clientUUID(ctx context.Context, clientID string) (string, error) {
	return c.firstID(ctx, "/clients?clientId="+url.QueryEscape(clientID), func(i idName) bool { return i.ClientID == clientID })
}

func (c *Client) orgID(ctx context.Context, alias string) (string, error) {
	return c.firstID(ctx, "/organizations?exact=true&search="+url.QueryEscape(alias), func(i idName) bool { return i.Alias == alias })
}

func (c *Client) scopeID(ctx context.Context, name string) (string, error) {
	return c.firstID(ctx, "/client-scopes", func(i idName) bool { return i.Name == name })
}

// LookupUser resolves a username to the provider user ID (the token `sub`).
func (c *Client) LookupUser(ctx context.Context, username string) (string, error) {
	return c.firstID(ctx, "/users?exact=true&username="+url.QueryEscape(username), func(i idName) bool { return i.Username == username })
}

func scopeName(tenant string) string   { return "tenant-" + tenant }
func roleName(a idp.Assignment) string { return a.Tenant + ":" + a.Role }

// EnsureTenant creates the organization, the tenant client scope, and offers the scope to the console clients.
func (c *Client) EnsureTenant(ctx context.Context, tenant string) error {
	if _, err := c.do(ctx, http.MethodPost, "/organizations",
		map[string]any{"name": tenant, "alias": tenant, "domains": []map[string]any{{"name": tenant + ".icarus.local"}}}, nil, http.StatusConflict); err != nil {
		return err
	}
	if _, err := c.do(ctx, http.MethodPost, "/client-scopes",
		map[string]any{"name": scopeName(tenant), "protocol": "openid-connect", "attributes": map[string]string{"include.in.token.scope": "true"}}, nil, http.StatusConflict); err != nil {
		return err
	}
	sid, err := c.scopeID(ctx, scopeName(tenant))
	if err != nil {
		return err
	}
	for _, cl := range c.cfg.ScopeClients {
		cid, err := c.clientUUID(ctx, cl)
		if err != nil {
			return err
		}
		if _, err := c.do(ctx, http.MethodPut, "/clients/"+cid+"/optional-client-scopes/"+sid, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

type roleRep struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c *Client) ensureRole(ctx context.Context, clientUUID string, a idp.Assignment) (roleRep, error) {
	name := roleName(a)
	if _, err := c.do(ctx, http.MethodPost, "/clients/"+clientUUID+"/roles", map[string]string{"name": name}, nil, http.StatusConflict); err != nil {
		return roleRep{}, err
	}
	var r roleRep
	if _, err := c.do(ctx, http.MethodGet, "/clients/"+clientUUID+"/roles/"+url.PathEscape(name), nil, &r); err != nil {
		return roleRep{}, err
	}
	// Map the role into the tenant's client scope so it is emitted only when that tenant is requested.
	sid, err := c.scopeID(ctx, scopeName(a.Tenant))
	if err != nil {
		return roleRep{}, err
	}
	_, err = c.do(ctx, http.MethodPost, "/client-scopes/"+sid+"/scope-mappings/clients/"+clientUUID, []roleRep{r}, nil)
	return r, err
}

func (c *Client) Grant(ctx context.Context, a idp.Assignment) error {
	if err := c.EnsureTenant(ctx, a.Tenant); err != nil {
		return err
	}
	cid, err := c.clientUUID(ctx, a.Module)
	if err != nil {
		return err
	}
	r, err := c.ensureRole(ctx, cid, a)
	if err != nil {
		return err
	}
	oid, err := c.orgID(ctx, a.Tenant)
	if err != nil {
		return err
	}
	// Membership: 201 created, 409 already a member.
	if _, err := c.do(ctx, http.MethodPost, "/organizations/"+oid+"/members", a.UserID, nil, http.StatusConflict); err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/users/"+a.UserID+"/role-mappings/clients/"+cid, []roleRep{r}, nil)
	return err
}

// Revoke removes the role mapping. Org membership is left in place (a tenant-level decision, not a role one).
func (c *Client) Revoke(ctx context.Context, a idp.Assignment) error {
	cid, err := c.clientUUID(ctx, a.Module)
	if err != nil {
		return err
	}
	var r roleRep
	st, err := c.do(ctx, http.MethodGet, "/clients/"+cid+"/roles/"+url.PathEscape(roleName(a)), nil, &r, http.StatusNotFound)
	if err != nil {
		return err
	}
	if st == http.StatusNotFound {
		return nil // nothing to revoke
	}
	_, err = c.do(ctx, http.MethodDelete, "/users/"+a.UserID+"/role-mappings/clients/"+cid, []roleRep{r}, nil)
	return err
}

// ListAssignments lists, per module client, every "<tenant>:<role>" client role and the users holding it.
func (c *Client) ListAssignments(ctx context.Context, modules []string) ([]idp.Assignment, error) {
	var out []idp.Assignment
	for _, m := range modules {
		cid, err := c.clientUUID(ctx, m)
		if err != nil {
			return nil, err
		}
		var roles []roleRep
		if _, err := c.do(ctx, http.MethodGet, "/clients/"+cid+"/roles?max=1000", nil, &roles); err != nil {
			return nil, err
		}
		for _, r := range roles {
			tenant, role, found := strings.Cut(r.Name, ":")
			if !found {
				continue // not a tenant-scoped role
			}
			for first := 0; ; first += 100 {
				var users []idName
				if _, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/clients/%s/roles/%s/users?first=%d&max=100", cid, url.PathEscape(r.Name), first), nil, &users); err != nil {
					return nil, err
				}
				for _, u := range users {
					out = append(out, idp.Assignment{UserID: u.ID, Tenant: tenant, Module: m, Role: role})
				}
				if len(users) < 100 {
					break
				}
			}
		}
	}
	return out, nil
}

// ListTenants returns the aliases of all organizations.
func (c *Client) ListTenants(ctx context.Context) ([]string, error) {
	var orgs []idName
	if _, err := c.do(ctx, http.MethodGet, "/organizations?max=1000", nil, &orgs); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(orgs))
	for _, o := range orgs {
		out = append(out, o.Alias)
	}
	return out, nil
}

// EnsureUser creates the user with the given ID, or updates profile and enabled state if it exists.
// Creation goes through partialImport because POST /users ignores a supplied id, and the id must equal Icarus's public_id
// so that the token `sub` never changes. Credentials are never touched here.
func (c *Client) EnsureUser(ctx context.Context, u idp.User) error {
	var cur map[string]any
	st, err := c.do(ctx, http.MethodGet, "/users/"+url.PathEscape(u.ID), nil, &cur, http.StatusNotFound)
	if err != nil {
		return err
	}
	if st == http.StatusNotFound {
		var res struct {
			Added   int `json:"added"`
			Skipped int `json:"skipped"`
		}
		_, err := c.do(ctx, http.MethodPost, "/partialImport", map[string]any{
			"ifResourceExists": "SKIP",
			"users": []map[string]any{{"id": u.ID, "username": u.Username, "email": u.Email, "firstName": u.FirstName,
				"lastName": u.LastName, "enabled": u.Enabled, "emailVerified": true}},
		}, &res)
		if err != nil {
			return err
		}
		if res.Added != 1 {
			return fmt.Errorf("keycloak: user %s not created (username or email already used by another user?)", u.Username)
		}
		return nil
	}
	changed := false
	set := func(k string, v any) {
		if cur[k] != v {
			cur[k], changed = v, true
		}
	}
	set("email", u.Email)
	set("firstName", u.FirstName)
	set("lastName", u.LastName)
	set("enabled", u.Enabled)
	if !changed {
		return nil
	}
	_, err = c.do(ctx, http.MethodPut, "/users/"+url.PathEscape(u.ID), cur, nil)
	return err
}
