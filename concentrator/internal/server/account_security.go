package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// Attempt limits. Each is a count per fixed window of seconds, kept in
// auth_attempts under a hashed key. The 24-hour limits are per account, so
// they hold however many sessions, addresses or codes an attacker uses.
const (
	// Sign-in attempts per client IP and per email address. A correct
	// password clears the address's count but not the IP's.
	loginLimit, loginWindow = 10, 15 * 60
	// Password reset requests per address and per client IP.
	resetRequestLimit, resetRequestWindow = 3, 15 * 60

	// TOTP codes per user: a short limit, and a daily lockout after which
	// the user is emailed and TOTP sign-in is refused until the window ends.
	mfaLimit, mfaWindow           = 10, 15 * 60
	mfaDailyLimit, mfaDailyWindow = 20, 24 * 3600
	// Passkey assertions per user. Kept separate from the TOTP counters so
	// that someone guessing TOTP codes cannot lock the owner out of passkeys.
	passkeyLimit, passkeyWindow = 10, 15 * 60

	// Registrations, per client IP and in total.
	registerIPLimit, registerIPWindow         = 5, 3600
	registerGlobalLimit, registerGlobalWindow = 100, 3600
	// Verification code resends, per client IP and in total (the existing
	// per-address limit also applies).
	resendIPLimit, resendIPWindow         = 10, 3600
	resendGlobalLimit, resendGlobalWindow = 200, 3600
	// "Someone tried to register with your address" notices per address.
	duplicateNoticeLimit, duplicateNoticeWindow = 1, 24 * 3600

	// Email verification and password reset code attempts per account. When
	// the limit is reached the outstanding code is discarded and no new code
	// is issued until the window ends.
	codeDailyLimit, codeDailyWindow = 10, 24 * 3600
	// Code attempts per client IP, across all accounts.
	codeIPLimit, codeIPWindow = 30, 3600
)

func mfaKey(userID string) string        { return store.Hash("mfa-user:" + userID) }
func mfaDailyKey(userID string) string   { return store.Hash("mfa-user-day:" + userID) }
func passkeyKey(userID string) string    { return store.Hash("passkey-user:" + userID) }
func verifyCodeKey(userID string) string { return store.Hash("verify-code-day:" + userID) }
func resetCodeKey(userID string) string  { return store.Hash("reset-code-day:" + userID) }
func (a *App) codeIPKey(r *http.Request) string {
	return store.Hash("code-ip:" + a.clientIP(r))
}

// overLimit counts one attempt against key and reports whether it exceeds
// limit. Errors are reported as over the limit so a database failure never
// admits unlimited attempts.
func (a *App) overLimit(ctx context.Context, key string, limit int, window int64) (int, bool) {
	n, err := a.countAttempt(ctx, key, window)
	if err != nil {
		log.Printf("count attempt: %v", err)
		return n, true
	}
	return n, n > limit
}

// matchTOTP checks a six-digit code against the secret for the current
// 30-second time step and one step either side, as totp.Validate does, and
// returns the step that matched so that it can be accepted only once.
func matchTOTP(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	current := now.Unix() / 30
	opts := totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	matched, ok := int64(0), false
	for step := current - 1; step <= current+1; step++ {
		want, err := totp.GenerateCodeCustom(secret, time.Unix(step*30, 0).UTC(), opts)
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			matched, ok = step, true
		}
	}
	return matched, ok
}

// notify emails a notice to an account holder. Failures are logged: the
// notice is informational and must not change the response.
func (a *App) notify(email, subject, body string) {
	if err := a.sendMail(email, subject, body); err != nil {
		log.Printf("notice delivery failed for address %s: %v", a.logAddress(email), err)
	}
}

// logAddress identifies an email address in the log without revealing it: a
// short HMAC under the MFA key, so the same address always gives the same
// tag but the tag cannot be checked against a list of addresses without
// the key.
func (a *App) logAddress(email string) string {
	m := hmac.New(sha256.New, a.Config.MFAKey)
	m.Write([]byte("log-address:" + email))
	return hex.EncodeToString(m.Sum(nil)[:6])
}

func (a *App) notifyMFALockout(u store.User) {
	a.notify(u.Email, "snusnu sign-in locked",
		fmt.Sprintf("Someone entered your password correctly but then entered %d incorrect authenticator codes within 24 hours, so authenticator-code sign-in to your snusnu account is locked for 24 hours. A passkey, if you have one, still works.\r\n\r\nIf this was not you, your password is known to someone else: change it now with Forgot password on the sign-in page.", mfaDailyLimit))
}

func (a *App) notifyResetLockout(u store.User) {
	a.notify(u.Email, "snusnu password reset locked",
		fmt.Sprintf("%d incorrect password reset codes were entered for your snusnu account within 24 hours, so password reset is disabled for your account for 24 hours. Your password has not been changed.\r\n\r\nIf you did not request a password reset, someone else may be trying to take over your account.", codeDailyLimit))
}

func (a *App) notifyDuplicateRegistration(email string) {
	a.notify(email, "snusnu registration attempt",
		"Someone tried to register a new snusnu account with this email address, which already has an account. No new account was created.\r\n\r\nIf this was you, sign in instead, or use \"Forgot password\" on the sign-in page. If you never verified your address, use the resend option on the verification page. If it was not you, you can ignore this message.")
}

// purgeUnverifiedUsers is part of the expired-records task.
func (a *App) purgeUnverifiedUsers(ctx context.Context) (int64, error) {
	n, printJobs, err := a.DB.PurgeUnverifiedUsers(ctx)
	for _, id := range printJobs {
		a.removePrintFile(id)
	}
	return n, err
}
