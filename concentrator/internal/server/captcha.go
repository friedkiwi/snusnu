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

// captchaAssessment verifies a token with projects.assessments.create. The
// API key travels in a header so it never appears in a URL or in an error.
func (a *App) captchaAssessment(w http.ResponseWriter, r *http.Request, token, action string) bool {
	body, err := json.Marshal(map[string]any{"event": map[string]string{
		"token":          token,
		"siteKey":        a.Config.CaptchaSiteKey,
		"expectedAction": action,
	}})
	if err != nil {
		http.Error(w, "server error", 500)
		return false
	}
	base := a.captchaAPIOrigin
	if base == "" {
		base = captchaCloudAPIOrigin
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, base+"/v1/projects/"+url.PathEscape(a.Config.CaptchaProject)+"/assessments", bytes.NewReader(body))
	if err != nil {
		http.Error(w, "server error", 500)
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Goog-Api-Key", a.Config.CaptchaAPIKey)
	resp, err := a.client.Do(req)
	if err != nil {
		log.Printf("reCAPTCHA assessment unavailable: %v", errors.Unwrap(err))
		http.Error(w, "reCAPTCHA unavailable", 503)
		return false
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
		http.Error(w, "reCAPTCHA unavailable", 503)
		return false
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
		http.Error(w, "reCAPTCHA unavailable", 503)
		return false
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
		http.Error(w, "reCAPTCHA failed", 403)
		return false
	}
	return true
}
