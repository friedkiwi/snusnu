package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DefaultRouterCredentialGraceDays applies when
// SNUSNU_ROUTER_CREDENTIAL_GRACE_DAYS is unset.
const DefaultRouterCredentialGraceDays = 7

// ParseRouterCredentialGrace parses SNUSNU_ROUTER_CREDENTIAL_GRACE_DAYS. An
// empty value selects the default.
func ParseRouterCredentialGrace(value string) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return DefaultRouterCredentialGraceDays, nil
	}
	days, err := strconv.Atoi(value)
	if err != nil || days < 1 || days > printRetentionLimitDays {
		return 0, fmt.Errorf("SNUSNU_ROUTER_CREDENTIAL_GRACE_DAYS must be a number of days from 1 to %d", printRetentionLimitDays)
	}
	return days, nil
}

// revokedRouterCredentialsTask is the revoked-router-credentials scheduled
// task.
func (a *App) revokedRouterCredentialsTask(ctx context.Context) (string, error) {
	grace := time.Duration(a.Config.RouterCredentialGraceDays) * 24 * time.Hour
	n, err := a.DB.CleanupRouterCredentials(ctx, time.Now(), grace)
	return fmt.Sprintf("Deleted %d router credentials revoked or expired more than %d days ago.", n, a.Config.RouterCredentialGraceDays), err
}
