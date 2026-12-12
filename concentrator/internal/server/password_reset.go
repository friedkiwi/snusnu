package server

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"golang.org/x/crypto/bcrypt"
)

func (a *App) passwordResetPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, "password_reset", map[string]any{"Email": r.URL.Query().Get("email"), "Requested": r.URL.Query().Get("requested") == "1", "CaptchaKey": a.Config.CaptchaSiteKey})
}

func (a *App) passwordResetRequest(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	if !a.captcha(w, r, "PASSWORD_RESET") {
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	if len(email) > 254 || !strings.Contains(email, "@") {
		http.Error(w, "invalid email", 400)
		return
	}
	// Every request counts, atomically, against the address and the client
	// IP before anything is sent.
	ipKey, _ := a.loginKeys(r, "")
	for _, key := range []string{store.Hash("password-reset-email:" + email), store.Hash("password-reset-ip:" + ipKey)} {
		if _, over := a.overLimit(r.Context(), key, resetRequestLimit, resetRequestWindow); over {
			http.Error(w, "too many requests; try later", 429)
			return
		}
	}
	u, err := a.DB.UserByEmail(r.Context(), email)
	if err == nil && u.VerifiedAt != 0 {
		// After too many wrong codes no new code is issued until the
		// window ends; the response stays the same.
		if n, err := a.attemptCount(r.Context(), resetCodeKey(u.ID)); err != nil || n >= codeDailyLimit {
			http.Redirect(w, r, "/password-reset?requested=1&email="+url.QueryEscape(email), 303)
			return
		}
		code, err := verificationCode()
		if err != nil {
			dbError(w, err)
			return
		}
		if err = a.DB.IssuePasswordReset(r.Context(), u.ID, code); err != nil {
			dbError(w, err)
			return
		}
		if err = a.sendEmailCode(email, code, "password reset"); err != nil {
			log.Printf("password reset delivery failed for user %s: %v", u.ID, err)
		}
	}
	http.Redirect(w, r, "/password-reset?requested=1&email="+url.QueryEscape(email), 303)
}

func (a *App) passwordResetComplete(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	code := r.FormValue("code")
	password := r.FormValue("new_password")
	if len(code) != 6 || len(password) < 12 || len(password) > 72 {
		http.Error(w, "invalid code or password", 400)
		return
	}
	ctx := r.Context()
	if _, over := a.overLimit(ctx, a.codeIPKey(r), codeIPLimit, codeIPWindow); over {
		http.Error(w, "too many attempts; try later", 429)
		return
	}
	u, err := a.DB.UserByEmail(ctx, email)
	if err != nil || u.VerifiedAt == 0 {
		http.Error(w, "invalid or expired code", 400)
		return
	}
	// Only attempts against a live code count towards the account's daily
	// limit, which holds however many codes are requested. Reaching it
	// discards the code, stops new codes for the rest of the window, and
	// tells the user.
	live, err := a.DB.HasLivePasswordReset(ctx, u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	if !live {
		http.Error(w, "invalid or expired code", 400)
		return
	}
	day, over := a.overLimit(ctx, resetCodeKey(u.ID), codeDailyLimit, codeDailyWindow)
	if over {
		a.DB.DiscardPasswordReset(ctx, u.ID)
		http.Error(w, "invalid or expired code", 400)
		return
	}
	if err = a.DB.VerifyPasswordResetCode(ctx, u.ID, code); err != nil {
		if errors.Is(err, store.ErrInvalidResetCode) {
			if day >= codeDailyLimit {
				a.DB.DiscardPasswordReset(ctx, u.ID)
				a.notifyResetLockout(u)
			}
			http.Error(w, "invalid or expired code", 400)
		} else {
			dbError(w, err)
		}
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		dbError(w, err)
		return
	}
	hadTelnet, err := a.DB.TelnetPasswordSetAt(ctx, u.ID)
	if err != nil {
		dbError(w, err)
		return
	}
	if err = a.DB.CompletePasswordResetVerified(r.Context(), u.ID, code, string(hash)); err != nil {
		if errors.Is(err, store.ErrInvalidResetCode) {
			http.Error(w, "invalid or expired code", 400)
		} else {
			dbError(w, err)
		}
		return
	}
	logTelnetPasswordReset(u.ID, hadTelnet, "password reset")
	a.clearSession(w)
	http.Redirect(w, r, "/login", 303)
}

func (a *App) adminResetPassword(w http.ResponseWriter, r *http.Request, admin store.User, session store.Session) {
	id := r.FormValue("id")
	if _, err := a.DB.UserByID(r.Context(), id); err != nil {
		http.Error(w, "unknown user", 404)
		return
	}
	random, err := store.Random()
	if err != nil {
		dbError(w, err)
		return
	}
	temporary := random[:24]
	hash, err := bcrypt.GenerateFromPassword([]byte(temporary), bcrypt.DefaultCost)
	if err != nil {
		dbError(w, err)
		return
	}
	hadTelnet, err := a.DB.TelnetPasswordSetAt(r.Context(), id)
	if err != nil {
		dbError(w, err)
		return
	}
	if err = a.DB.AdminResetPassword(r.Context(), id, string(hash)); err != nil {
		dbError(w, err)
		return
	}
	logTelnetPasswordReset(id, hadTelnet, "admin password reset")
	a.render(w, "admin_password_reset", map[string]any{"User": admin, "CSRF": session.CSRF, "Temporary": temporary, "TargetID": id})
}
