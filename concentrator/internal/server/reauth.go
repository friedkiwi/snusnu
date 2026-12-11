package server

import (
	"net/http"
	"sync"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"golang.org/x/crypto/bcrypt"
)

// Adding or removing a second factor needs the account password, unless the
// session proved it, or finished signing in, within recentAuthWindow seconds.
// Password confirmations are counted per user, so a stolen session cookie
// cannot be used to guess the password.
const (
	recentAuthWindow          = 5 * 60
	reauthLimit, reauthWindow = 10, 15 * 60
)

func reauthKey(userID string) string { return store.Hash("reauth-user:" + userID) }

// recentAuth records, per session ID, when the session last authenticated.
// It is held in memory: the instance lease means one process serves the
// database, and a restart only costs the user one more password prompt.
type recentAuth struct {
	mu sync.Mutex
	at map[string]int64
}

func (a *App) markRecentAuth(sessionID string) {
	now := store.Now()
	a.recentAuth.mu.Lock()
	defer a.recentAuth.mu.Unlock()
	if a.recentAuth.at == nil {
		a.recentAuth.at = make(map[string]int64)
	}
	for id, at := range a.recentAuth.at {
		if at+recentAuthWindow <= now {
			delete(a.recentAuth.at, id)
		}
	}
	a.recentAuth.at[sessionID] = now
}

func (a *App) recentlyAuthenticated(sessionID string) bool {
	a.recentAuth.mu.Lock()
	defer a.recentAuth.mu.Unlock()
	at, ok := a.recentAuth.at[sessionID]
	return ok && at+recentAuthWindow > store.Now()
}

func (a *App) forgetRecentAuth(sessionID string) {
	a.recentAuth.mu.Lock()
	defer a.recentAuth.mu.Unlock()
	delete(a.recentAuth.at, sessionID)
}

// reauthenticate admits a change to the account's second factors when the
// session authenticated recently or the request carries the current password
// in current_password. Otherwise it writes the refusal and returns false.
//
// Every account has a password: registration requires one and sign-in checks
// it, so no session can belong to an account without one. Should such an
// account appear, it is refused and pointed at password reset, whose emailed
// code is the account's recovery path anyway; a second factor alone is not
// accepted, because the change may be the removal of that very factor.
func (a *App) reauthenticate(w http.ResponseWriter, r *http.Request, u store.User, s store.Session) bool {
	if a.recentlyAuthenticated(s.ID) {
		return true
	}
	password := r.FormValue("current_password")
	if password == "" {
		http.Error(w, "confirm this change with your current password", http.StatusForbidden)
		return false
	}
	if u.PasswordHash == "" {
		http.Error(w, "this account has no password; set one with Forgot password on the sign-in page", http.StatusForbidden)
		return false
	}
	if _, over := a.overLimit(r.Context(), reauthKey(u.ID), reauthLimit, reauthWindow); over {
		http.Error(w, "too many attempts; try later", http.StatusTooManyRequests)
		return false
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		http.Error(w, "current password is incorrect", http.StatusForbidden)
		return false
	}
	a.refundAttempt(r.Context(), reauthKey(u.ID))
	a.markRecentAuth(s.ID)
	return true
}
