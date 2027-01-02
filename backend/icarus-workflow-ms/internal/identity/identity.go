// Package identity maps between token subjects (immutable public UUIDs, Phase 2
// WP3) and usernames, via auth-ms's internal POST /api/v1/internal/users/resolve.
//
// workflow-ms stores subjects (requester, assignee, actor, SSE target) and uses
// this package to show usernames in responses, to accept a username where a user
// is typed in (delegation, USER candidates in templates), and to migrate rows
// written before the switch, when subjects were usernames.
package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sync"
	"time"
)

// User is one resolved principal.
type User struct {
	ID       string `json:"id"`
	Username string `json:"username"`
}

// ResolveFunc looks up users by IDs and/or usernames; unknown values are absent.
type ResolveFunc func(ids, usernames []string) ([]User, error)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// LooksLikeSubject reports whether v has the shape of a public UUID subject.
func LooksLikeSubject(v string) bool { return uuidPattern.MatchString(v) }

// HTTPResolver calls auth-ms. post is usually svcauth.Client.Post.
func HTTPResolver(authInternalURL string, post func(url, contentType string, body io.Reader) (*http.Response, error)) ResolveFunc {
	return func(ids, usernames []string) ([]User, error) {
		if len(ids) == 0 && len(usernames) == 0 {
			return nil, nil
		}
		body, _ := json.Marshal(map[string][]string{"ids": ids, "usernames": usernames})
		resp, err := post(authInternalURL+"/api/v1/internal/users/resolve", "application/json", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("resolve users: auth-ms returned %d", resp.StatusCode)
		}
		var out struct {
			Users []User `json:"users"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return nil, err
		}
		return out.Users, nil
	}
}

// Directory caches resolved names. All methods are safe on a nil *Directory and
// fall back to returning the input unchanged.
type Directory struct {
	resolve ResolveFunc
	ttl     time.Duration

	mu     sync.Mutex
	byID   map[string]entry // subject -> username
	byName map[string]entry // username -> subject
}

type entry struct {
	val string
	at  time.Time
}

// NewDirectory wraps a resolver with a cache of the given TTL.
func NewDirectory(resolve ResolveFunc, ttl time.Duration) *Directory {
	return &Directory{resolve: resolve, ttl: ttl, byID: map[string]entry{}, byName: map[string]entry{}}
}

// Names returns subject -> username for the given subjects. Unknown subjects,
// "system" and resolver failures are simply missing from the map.
func (d *Directory) Names(subjects ...string) map[string]string {
	out := map[string]string{}
	if d == nil {
		return out
	}
	var miss []string
	seen := map[string]bool{}
	now := time.Now()
	d.mu.Lock()
	for _, s := range subjects {
		if s == "" || seen[s] || !LooksLikeSubject(s) {
			continue
		}
		seen[s] = true
		if e, ok := d.byID[s]; ok && now.Sub(e.at) < d.ttl {
			out[s] = e.val
		} else {
			miss = append(miss, s)
		}
	}
	d.mu.Unlock()
	if len(miss) == 0 {
		return out
	}
	users, err := d.resolveChunks(miss, nil)
	if err != nil {
		return out
	}
	d.remember(users)
	for _, u := range users {
		out[u.ID] = u.Username
	}
	return out
}

// Name returns the username for a subject, or the subject itself if unknown.
func (d *Directory) Name(subject string) string {
	if n, ok := d.Names(subject)[subject]; ok {
		return n
	}
	return subject
}

// SubjectFor turns a typed-in user reference (a subject or a username) into a
// subject. ok is false if neither resolves.
func (d *Directory) SubjectFor(ref string) (string, bool) {
	if d == nil || ref == "" {
		return "", false
	}
	if LooksLikeSubject(ref) {
		if _, ok := d.Names(ref)[ref]; ok {
			return ref, true
		}
	}
	now := time.Now()
	d.mu.Lock()
	if e, ok := d.byName[ref]; ok && now.Sub(e.at) < d.ttl {
		d.mu.Unlock()
		return e.val, true
	}
	d.mu.Unlock()
	users, err := d.resolveChunks(nil, []string{ref})
	if err != nil {
		return "", false
	}
	d.remember(users)
	for _, u := range users {
		if u.Username == ref {
			return u.ID, true
		}
	}
	return "", false
}

// SubjectsForUsernames resolves many usernames at once (used by the migration).
func (d *Directory) SubjectsForUsernames(names []string) (map[string]string, error) {
	if d == nil {
		return nil, errors.New("identity directory not configured")
	}
	users, err := d.resolveChunks(nil, names)
	if err != nil {
		return nil, err
	}
	d.remember(users)
	out := map[string]string{}
	for _, u := range users {
		out[u.Username] = u.ID
	}
	return out, nil
}

const chunk = 200

func (d *Directory) resolveChunks(ids, names []string) ([]User, error) {
	var all []User
	for len(ids) > 0 || len(names) > 0 {
		var ci, cn []string
		ci, ids = take(ids, chunk)
		cn, names = take(names, chunk-len(ci))
		users, err := d.resolve(ci, cn)
		if err != nil {
			return nil, err
		}
		all = append(all, users...)
	}
	return all, nil
}

func take(s []string, n int) ([]string, []string) {
	if n <= 0 {
		return nil, s
	}
	if len(s) <= n {
		return s, nil
	}
	return s[:n], s[n:]
}

func (d *Directory) remember(users []User) {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, u := range users {
		d.byID[u.ID] = entry{u.Username, now}
		d.byName[u.Username] = entry{u.ID, now}
	}
}
