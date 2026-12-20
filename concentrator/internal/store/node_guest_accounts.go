package store

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// schemaV26 adds an owner's optional guest sign-on for a system: a user
// profile and password other participants may use to sign on, shown on the
// system's directory page. Like a description it belongs to the owner's
// directory entry (cp_name holds the entry's name, see schemaV22). It is a
// table of its own, so older binaries ignore it.
var schemaV26 = []string{
	`CREATE TABLE node_guest_accounts (owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, netid TEXT NOT NULL, cp_name TEXT NOT NULL, user_profile TEXT NOT NULL, password TEXT NOT NULL, updated_at BIGINT NOT NULL, PRIMARY KEY(owner_id,netid,cp_name))`,
}

// GuestPasswordMax is the longest guest password in characters, the
// OS/400 limit at password level 2 or 3.
const GuestPasswordMax = 128

// GuestAccount is an owner's published guest sign-on for a system.
type GuestAccount struct{ UserProfile, Password string }

var (
	// ErrGuestUserProfile is returned for a user profile that is not an
	// OS/400 name of up to 10 characters.
	ErrGuestUserProfile = errors.New("the guest user profile must be an OS/400 name of up to 10 characters")
	// ErrGuestPassword is returned for a password that is too long, has a
	// blank or control character, or comes without a user profile.
	ErrGuestPassword = errors.New("the guest password can be at most 128 characters with no blanks, and needs a user profile")
)

// NormalizeGuestAccount uppercases and checks a guest sign-on. Both fields
// empty means no guest account.
func NormalizeGuestAccount(userProfile, password string) (GuestAccount, error) {
	user := strings.ToUpper(strings.TrimSpace(userProfile))
	password = strings.TrimSpace(password)
	if user == "" {
		if password != "" {
			return GuestAccount{}, ErrGuestPassword
		}
		return GuestAccount{}, nil
	}
	if !isOS400Name(user) {
		return GuestAccount{}, ErrGuestUserProfile
	}
	if utf8.RuneCountInString(password) > GuestPasswordMax || strings.IndexFunc(password, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == utf8.RuneError
	}) >= 0 {
		return GuestAccount{}, ErrGuestPassword
	}
	return GuestAccount{UserProfile: user, Password: password}, nil
}

// isOS400Name reports whether s is an OS/400 simple name: up to 10
// characters, A-Z, $, # or @ first, then those, digits or underscore.
func isOS400Name(s string) bool {
	if s == "" || len(s) > 10 {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r == '$', r == '#', r == '@':
		case i > 0 && (r >= '0' && r <= '9' || r == '_'):
		default:
			return false
		}
	}
	return true
}

// SetGuestAccount stores an owner's guest sign-on for an entry; an
// empty user profile removes it. The account must already be normalized.
func (s *Store) SetGuestAccount(ctx context.Context, key NodeKey, account GuestAccount) error {
	if account.UserProfile == "" {
		_, err := s.Exec(ctx, "DELETE FROM node_guest_accounts WHERE owner_id=? AND netid=? AND cp_name=?", key.OwnerID, key.NetID, key.Name)
		return err
	}
	_, err := s.Exec(ctx, "INSERT INTO node_guest_accounts(owner_id,netid,cp_name,user_profile,password,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(owner_id,netid,cp_name) DO UPDATE SET user_profile=excluded.user_profile,password=excluded.password,updated_at=excluded.updated_at", key.OwnerID, key.NetID, key.Name, account.UserProfile, account.Password, Now())
	return err
}
