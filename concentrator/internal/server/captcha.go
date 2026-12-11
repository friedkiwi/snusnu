package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
)

const (
	captchaClassicScript  = "https://www.google.com/recaptcha/api.js"
	captchaCloudScript    = "https://www.google.com/recaptcha/enterprise.js"
	captchaCloudAPIOrigin = "https://recaptchaenterprise.googleapis.com"
)

// validateCaptchaConfig accepts no reCAPTCHA, a site key with a legacy
// siteverify secret, or a site key with a Google Cloud project and API key.
func validateCaptchaConfig(cfg Config) error {
	cloud := cfg.CaptchaProject != "" || cfg.CaptchaAPIKey != ""
	if cloud && (cfg.CaptchaProject == "" || cfg.CaptchaAPIKey == "") {
		return errors.New("SNUSNU_RECAPTCHA_PROJECT and SNUSNU_RECAPTCHA_API_KEY must be set together")
	}
	if strings.HasPrefix(cfg.CaptchaSecret, "AIza") {
		return errors.New("SNUSNU_RECAPTCHA_SECRET holds a Google Cloud API key; set it as SNUSNU_RECAPTCHA_API_KEY together with SNUSNU_RECAPTCHA_PROJECT")
	}
	if cloud && cfg.CaptchaSecret != "" {
		return errors.New("set either SNUSNU_RECAPTCHA_SECRET or SNUSNU_RECAPTCHA_PROJECT with SNUSNU_RECAPTCHA_API_KEY, not both")
	}
	verifier := cloud || cfg.CaptchaSecret != ""
	if (cfg.CaptchaSiteKey == "") != !verifier {
		return errors.New("reCAPTCHA needs SNUSNU_RECAPTCHA_SITE_KEY and either SNUSNU_RECAPTCHA_SECRET or SNUSNU_RECAPTCHA_PROJECT with SNUSNU_RECAPTCHA_API_KEY")
	}
	return nil
}

// captchaScript is the widget script matching the configured verification.
func (a *App) captchaScript() string {
	if a.Config.CaptchaAPIKey != "" {
		return captchaCloudScript
	}
	return captchaClassicScript
}

// captcha checks the request's reCAPTCHA token for action and answers the
// request with a plain error when it fails.
func (a *App) captcha(w http.ResponseWriter, r *http.Request, action string) bool {
	if status, message := a.checkCaptcha(r, action); status != 0 {
		http.Error(w, message, status)
		return false
	}
	return true
}

// checkCaptcha returns 0 when the token is accepted or reCAPTCHA is off,
// otherwise an HTTP status and a message for the user.
func (a *App) checkCaptcha(r *http.Request, action string) (int, string) {
	if a.Config.CaptchaSiteKey == "" {
		return 0, ""
	}
	token := r.FormValue("g-recaptcha-response")
	if token == "" {
		return http.StatusBadRequest, "Complete the reCAPTCHA to continue."
	}
	if a.Config.CaptchaAPIKey != "" {
		return a.captchaAssessment(r, token, action)
	}
	return a.captchaSiteverify(r, token)
}

func (a *App) captchaSiteverify(r *http.Request, token string) (int, string) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "https://www.google.com/recaptcha/api/siteverify", strings.NewReader(url.Values{"secret": {a.Config.CaptchaSecret}, "response": {token}}.Encode()))
	if err != nil {
		return http.StatusInternalServerError, "server error"
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.client.Do(req)
	if err != nil {
		log.Printf("reCAPTCHA siteverify unavailable: %v", errors.Unwrap(err))
		return http.StatusServiceUnavailable, "reCAPTCHA is unavailable; try again shortly."
	}
	defer resp.Body.Close()
	var result struct {
		Success    bool     `json:"success"`
		Hostname   string   `json:"hostname"`
		ErrorCodes []string `json:"error-codes"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&result) != nil || !result.Success {
		log.Printf("reCAPTCHA verification failed: status=%d errors=%v", resp.StatusCode, result.ErrorCodes)
		return http.StatusForbidden, "reCAPTCHA failed; try again."
	}
	if result.Hostname != mustHost(a.Config.Origin) {
		log.Printf("reCAPTCHA hostname mismatch: token for %q, origin %q", result.Hostname, mustHost(a.Config.Origin))
		return http.StatusForbidden, "reCAPTCHA failed; try again."
	}
	return 0, ""
}

// captchaAssessment verifies a token with projects.assessments.create. The
// API key travels in a header so it never appears in a URL or in an error.
func (a *App) captchaAssessment(r *http.Request, token, action string) (int, string) {
	body, err := json.Marshal(map[string]any{"event": map[string]string{
		"token":          token,
		"siteKey":        a.Config.CaptchaSiteKey,
		"expectedAction": action,
	}})
	if err != nil {
		return http.StatusInternalServerError, "server error"
	}
	base := a.captchaAPIOrigin
	if base == "" {
		base = captchaCloudAPIOrigin
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, base+"/v1/projects/"+url.PathEscape(a.Config.CaptchaProject)+"/assessments", bytes.NewReader(body))
	if err != nil {
		return http.StatusInternalServerError, "server error"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Goog-Api-Key", a.Config.CaptchaAPIKey)
	resp, err := a.client.Do(req)
	if err != nil {
		log.Printf("reCAPTCHA assessment unavailable: %v", errors.Unwrap(err))
		return http.StatusServiceUnavailable, "reCAPTCHA is unavailable; try again shortly."
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var failure struct {
			Error struct {
				Status  string `json:"status"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &failure)
		log.Printf("reCAPTCHA assessment refused: HTTP %d %s: %s", resp.StatusCode, failure.Error.Status, failure.Error.Message)
		return http.StatusServiceUnavailable, "reCAPTCHA is unavailable; try again shortly."
	}
	var result struct {
		TokenProperties struct {
			Valid         bool   `json:"valid"`
			InvalidReason string `json:"invalidReason"`
			Hostname      string `json:"hostname"`
			Action        string `json:"action"`
		} `json:"tokenProperties"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		log.Printf("reCAPTCHA assessment unreadable: %v", err)
		return http.StatusServiceUnavailable, "reCAPTCHA is unavailable; try again shortly."
	}
	tp := result.TokenProperties
	var problem string
	switch {
	case !tp.Valid:
		problem = "invalid token: " + tp.InvalidReason
	case tp.Hostname != mustHost(a.Config.Origin):
		problem = fmt.Sprintf("token for host %q, origin %q", tp.Hostname, mustHost(a.Config.Origin))
	case tp.Action != action:
		problem = fmt.Sprintf("token for action %q, expected %q", tp.Action, action)
	}
	if problem != "" {
		log.Printf("reCAPTCHA verification failed: %s", problem)
		return http.StatusForbidden, "reCAPTCHA failed; try again."
	}
	return 0, ""
}
