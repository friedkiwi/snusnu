package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

// schemaV21 adds the Telnet password: a second, revocable password for
// signing on to the TN5250 gateway. It is stored as a bcrypt hash of its
// upper-case form, with the time it was set; both are cleared together, and
// both go with the users row when the account is deleted.
var schemaV21 = []string{
	`ALTER TABLE users ADD COLUMN telnet_password_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE users ADD COLUMN telnet_password_set_at BIGINT NOT NULL DEFAULT 0`,
}

// Telnet password length limits, in characters.
const (
	TelnetPasswordMin = 8
	TelnetPasswordMax = 20
)

// ErrInvalidTelnetPassword is returned for a Telnet password that is not 8 to
// 20 letters A-Z and digits 0-9.
var ErrInvalidTelnetPassword = errors.New("the Telnet password must be 8 to 20 letters (A-Z) and digits (0-9)")

// NormalizeTelnetPassword returns the Telnet password in upper case, the form
// that is hashed and compared, and reports whether it is valid: 8 to 20
// letters A-Z and digits 0-9, in either case. 5250 sign-on fields carry only
// this character set reliably, and often only in upper case.
func NormalizeTelnetPassword(password string) (string, bool) {
	if len(password) < TelnetPasswordMin || len(password) > TelnetPasswordMax {
		return "", false
	}
	b := []byte(password)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = c - 'a' + 'A'
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		default:
			return "", false
		}
	}
	return string(b), true
}

// SetTelnetPassword validates the password, stores its hash and records the
// time it was set. It returns ErrInvalidTelnetPassword for an invalid
// password and sql.ErrNoRows for an unknown user.
func (s *Store) SetTelnetPassword(ctx context.Context, userID, password string) error {
	normal, ok := NormalizeTelnetPassword(password)
	if !ok {
		return ErrInvalidTelnetPassword
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(normal), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	res, err := s.Exec(ctx, "UPDATE users SET telnet_password_hash=?,telnet_password_set_at=? WHERE id=?", string(hash), Now(), userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		if err == nil {
			err = sql.ErrNoRows
		}
		return err
	}
	return nil
}

// ClearTelnetPassword removes the user's Telnet password and its set time. It
// reports whether there was one to remove.
func (s *Store) ClearTelnetPassword(ctx context.Context, userID string) (bool, error) {
	res, err := s.Exec(ctx, "UPDATE users SET telnet_password_hash='',telnet_password_set_at=0 WHERE id=? AND telnet_password_hash<>''", userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// TelnetPasswordSetAt returns when the user's Telnet password was set, or 0
// if the user has none.
func (s *Store) TelnetPasswordSetAt(ctx context.Context, userID string) (int64, error) {
	var at int64
	err := s.Row(ctx, "SELECT telnet_password_set_at FROM users WHERE id=? AND telnet_password_hash<>''", userID).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return at, err
}

// TelnetCredential returns the user with the given username, matched without
// regard to case, and the hash of their Telnet password, which is empty if
// they have none. An unknown or empty username gives sql.ErrNoRows.
func (s *Store) TelnetCredential(ctx context.Context, username string) (User, string, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" {
		return User{}, "", sql.ErrNoRows
	}
	var u User
	var public int
	var hash string
	err := s.Row(ctx, "SELECT "+userColumns+",telnet_password_hash FROM users WHERE username=?", username).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.Role, &u.VerifiedAt, &u.TOTPSecret, &u.PendingTOTP, &u.Username, &u.FirstName, &u.LastName, &public, &u.NetID, &hash)
	u.PublicEmail = public != 0
	return u, hash, err
}

var (
	dummyTelnetOnce sync.Once
	dummyTelnetHash []byte
)

// CheckTelnetPassword reports whether password, in either case, matches the
// stored hash. An empty hash, for an unknown user or one without a Telnet
// password, is checked against a dummy hash so that the answer takes as long
// as for a real one, and is always false.
func CheckTelnetPassword(hash, password string) bool {
	normal, valid := NormalizeTelnetPassword(password)
	if !valid {
		normal = strings.ToUpper(password)
	}
	if hash == "" {
		dummyTelnetOnce.Do(func() {
			dummyTelnetHash, _ = bcrypt.GenerateFromPassword([]byte("NOTATELNETPASSWORD"), bcrypt.DefaultCost)
		})
		bcrypt.CompareHashAndPassword(dummyTelnetHash, []byte(normal))
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(normal)) == nil && valid
}
