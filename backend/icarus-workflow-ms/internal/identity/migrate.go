package identity

import (
	"sort"
	"time"
)

// SubjectMigration is the name recorded once the username -> UUID rewrite is done.
const SubjectMigration = "p2wp3_username_subjects_to_uuid"

// SubjectStore is the part of the repository the migration needs.
type SubjectStore interface {
	IdentityMigrationDone(name string) (bool, error)
	DistinctStoredSubjects() ([]string, error)
	RewriteSubjects(mapping map[string]string) (int64, error)
	MarkIdentityMigrationDone(name string) error
}

// MigrateSubjects rewrites subjects stored before Phase 2 WP3 (usernames) to public
// UUIDs, once. Values that already look like UUIDs and "system" are left alone;
// usernames auth-ms doesn't know (deleted users) are kept and logged. It returns
// an error, without marking anything, if auth-ms can't be reached: call again.
func MigrateSubjects(store SubjectStore, dir *Directory, logf func(string, ...interface{})) error {
	if done, err := store.IdentityMigrationDone(SubjectMigration); err != nil || done {
		return err
	}
	values, err := store.DistinctStoredSubjects()
	if err != nil {
		return err
	}
	var legacy []string
	for _, v := range values {
		if v != "system" && !LooksLikeSubject(v) {
			legacy = append(legacy, v)
		}
	}
	if len(legacy) > 0 {
		mapping, err := dir.SubjectsForUsernames(legacy)
		if err != nil {
			return err
		}
		var unresolved []string
		for _, v := range legacy {
			if _, ok := mapping[v]; !ok {
				unresolved = append(unresolved, v)
			}
		}
		n, err := store.RewriteSubjects(mapping)
		if err != nil {
			return err
		}
		sort.Strings(unresolved)
		logf("[identity] migrated %d username subjects to UUIDs (%d rows); unresolved, kept as-is: %v", len(mapping), n, unresolved)
	} else {
		logf("[identity] no username subjects to migrate")
	}
	return store.MarkIdentityMigrationDone(SubjectMigration)
}

// MigrateSubjectsInBackground retries MigrateSubjects until it succeeds, so the
// service can start before auth-ms is up. Until it finishes, rows written before
// the switch are not matched by new UUID subjects (e.g. old carts are not listed).
func MigrateSubjectsInBackground(store SubjectStore, dir *Directory, logf func(string, ...interface{})) {
	go func() {
		delay := 2 * time.Second
		for {
			err := MigrateSubjects(store, dir, logf)
			if err == nil {
				return
			}
			logf("[identity] subject migration not done yet (%v); retrying in %s", err, delay)
			time.Sleep(delay)
			if delay < time.Minute {
				delay *= 2
			}
		}
	}()
}
