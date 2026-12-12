package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

// loginKeys returns the sign-in attempt keys for the client IP and the
// email address.
func (a *App) loginKeys(r *http.Request, email string) (ipKey, emailKey string) {
	return loginIPKey(a.clientIP(r)), loginEmailKey(email)
}

// loginIPKey and loginEmailKey are the sign-in attempt keys shared by the web
// sign-in and the TN5250 sign-on.
func loginIPKey(ip string) string       { return store.Hash("login-ip:" + ip) }
func loginEmailKey(email string) string { return store.Hash("login-email:" + email) }
func (a *App) clearFailures(r *http.Request, keys []string) {
	for _, key := range keys {
		a.DB.Exec(r.Context(), "DELETE FROM auth_attempts WHERE id=?", key)
	}
}

// countAttempt records one attempt against key and returns the number of
// attempts in the current fixed window, including this one. The insert, the
// window reset and the read are one statement, so concurrent requests each see
// a distinct count and a caller that rejects counts above its limit admits at
// most that many attempts per window. Callers decide on the returned count
// before doing the work being limited.
func (a *App) countAttempt(ctx context.Context, key string, window int64) (int, error) {
	now := store.Now()
	var count int
	err := a.DB.Row(ctx, `INSERT INTO auth_attempts(id,count,reset_at) VALUES(?,1,?)
		ON CONFLICT(id) DO UPDATE SET count=CASE WHEN auth_attempts.reset_at<=? THEN 1 ELSE auth_attempts.count+1 END,
		reset_at=CASE WHEN auth_attempts.reset_at<=? THEN ? ELSE auth_attempts.reset_at END
		RETURNING count`, key, now+window, now, now, now+window).Scan(&count)
	return count, err
}

// attemptCount returns the attempts recorded against key in its current
// window without recording one.
func (a *App) attemptCount(ctx context.Context, key string) (int, error) {
	var count int
	err := a.DB.Row(ctx, "SELECT count FROM auth_attempts WHERE id=? AND reset_at>?", key, store.Now()).Scan(&count)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return count, err
}

// refundAttempt takes back one attempt counted by countAttempt, for an
// attempt that succeeded and should not count towards a lockout.
func (a *App) refundAttempt(ctx context.Context, key string) {
	a.DB.Exec(ctx, "UPDATE auth_attempts SET count=count-1 WHERE id=? AND count>0 AND reset_at>?", key, store.Now())
}
