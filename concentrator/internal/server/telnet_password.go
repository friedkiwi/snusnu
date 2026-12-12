package server

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"strings"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

// Errors returned by TelnetSignOn.
var (
	// ErrTelnetSignOnFailed means the username or Telnet password is wrong,
	// or the account cannot sign on over Telnet. The cases are not told
	// apart, so a caller cannot learn which usernames exist.
	ErrTelnetSignOnFailed = errors.New("the user or Telnet password is incorrect")
	// ErrTelnetSignOnLimited means too many sign-in attempts were made from
	// the client's address or against the account; try again later.
	ErrTelnetSignOnLimited = errors.New("too many sign-on attempts; try again later")
)

// securityLog records an account security event in the server log. Callers
// pass user IDs and client addresses, never passwords or email addresses.
func securityLog(format string, args ...any) {
	log.Printf("account security: "+format, args...)
}

// TelnetSignOn checks a TN5250 sign-on: the username, matched without regard
// to case, and the user's Telnet password. clientIP is the address of the
// TN5250 client.
//
// Attempts count against the same per-address and per-account limits as the
// web sign-in, so failures on either path add up. It returns
// ErrTelnetSignOnLimited when a limit is reached and ErrTelnetSignOnFailed for
// a wrong username or password, a user without a Telnet password, and an
// unverified account. Any other error is a server fault. Every outcome is
// written to the security log.
func (a *App) TelnetSignOn(ctx context.Context, username, password string, clientIP netip.Addr) (store.User, error) {
	ip := clientIP.Unmap().WithZone("").String()
	username = strings.ToLower(strings.TrimSpace(username))
	// As in the web sign-in, the attempt counts against the client address
	// first and then the account, before the password is checked.
	ipKey := loginIPKey(ip)
	if _, over := a.overLimit(ctx, ipKey, loginLimit, loginWindow); over {
		securityLog("telnet sign-on refused from %s: too many attempts from this address", ip)
		return store.User{}, ErrTelnetSignOnLimited
	}
	var u store.User
	var hash string
	var err error
	if usernamePattern.MatchString(username) {
		u, hash, err = a.DB.TelnetCredential(ctx, username)
	} else {
		err = sql.ErrNoRows
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return store.User{}, err
	}
	known := err == nil
	// A known account shares the web sign-in's counter for its address. An
	// unknown username gets a counter of its own, so the limit applies the
	// same way and does not reveal which usernames exist.
	accountKey := store.Hash("login-telnet-user:" + username)
	if known {
		accountKey = loginEmailKey(u.Email)
	}
	if _, over := a.overLimit(ctx, accountKey, loginLimit, loginWindow); over {
		if known {
			securityLog("telnet sign-on refused for user %s from %s: too many attempts", u.ID, ip)
		} else {
			securityLog("telnet sign-on refused for an unknown user from %s: too many attempts", ip)
		}
		return store.User{}, ErrTelnetSignOnLimited
	}
	if !store.CheckTelnetPassword(hash, password) || !known {
		switch {
		case !known:
			securityLog("telnet sign-on failed for an unknown user from %s", ip)
		case hash == "":
			securityLog("telnet sign-on failed for user %s from %s: no Telnet password set", u.ID, ip)
		default:
			securityLog("telnet sign-on failed for user %s from %s: wrong Telnet password", u.ID, ip)
		}
		return store.User{}, ErrTelnetSignOnFailed
	}
	// A correct password clears the account's counter and takes back this
	// attempt from the address's, as the web sign-in does.
	a.DB.Exec(ctx, "DELETE FROM auth_attempts WHERE id=?", accountKey)
	a.refundAttempt(ctx, ipKey)
	if u.VerifiedAt == 0 {
		securityLog("telnet sign-on failed for user %s from %s: email address not verified", u.ID, ip)
		return store.User{}, ErrTelnetSignOnFailed
	}
	securityLog("telnet sign-on succeeded for user %s from %s", u.ID, ip)
	return u, nil
}

// telnetPasswordSet sets or changes the Telnet password. Like a change to the
// second factors, it needs a recent sign-in or the current web password.
func (a *App) telnetPasswordSet(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	if u.Username == "" {
		http.Error(w, "set a username in your profile before you set a Telnet password", http.StatusBadRequest)
		return
	}
	if !a.reauthenticate(w, r, u, s) {
		return
	}
	password := r.FormValue("telnet_password")
	if _, ok := store.NormalizeTelnetPassword(password); !ok {
		http.Error(w, "the Telnet password must be 8 to 20 letters (A-Z) and digits (0-9)", http.StatusBadRequest)
		return
	}
	if !strings.EqualFold(password, r.FormValue("telnet_password_confirm")) {
		http.Error(w, "the two Telnet passwords do not match", http.StatusBadRequest)
		return
	}
	previous, err := a.DB.TelnetPasswordSetAt(r.Context(), u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	if err = a.DB.SetTelnetPassword(r.Context(), u.ID, password); err != nil {
		dbError(w, err)
		return
	}
	if previous != 0 {
		securityLog("telnet password changed for user %s from %s", u.ID, a.clientIP(r))
	} else {
		securityLog("telnet password set for user %s from %s", u.ID, a.clientIP(r))
	}
	http.Redirect(w, r, "/settings#telnet-password", http.StatusSeeOther)
}

// telnetPasswordRemove removes the Telnet password, with the same check as
// telnetPasswordSet.
func (a *App) telnetPasswordRemove(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) {
	at, err := a.DB.TelnetPasswordSetAt(r.Context(), u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	if at == 0 {
		http.Error(w, "no Telnet password is set", http.StatusBadRequest)
		return
	}
	if !a.reauthenticate(w, r, u, s) {
		return
	}
	removed, err := a.DB.ClearTelnetPassword(r.Context(), u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	if removed {
		securityLog("telnet password removed for user %s from %s", u.ID, a.clientIP(r))
	}
	http.Redirect(w, r, "/settings#telnet-password", http.StatusSeeOther)
}

// logTelnetPasswordReset records that a password reset cleared the user's
// Telnet password; hadTelnet is its set time read before the reset.
func logTelnetPasswordReset(userID string, hadTelnet int64, how string) {
	if hadTelnet != 0 {
		securityLog("telnet password cleared for user %s by %s", userID, how)
	}
}
