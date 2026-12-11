package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"html/template"
	"net/url"
	"strconv"
	"strings"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

// gravatarDefault is the image Gravatar serves for addresses without an
// avatar, so every user still gets a neutral silhouette.
const gravatarDefault = "mp"

// gravatarHash is the SHA-256 hex digest Gravatar uses to look up an address.
func gravatarHash(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(sum[:])
}

// gravatarURL never carries the address itself, only its hash. The image is
// requested at twice the display size for high-density screens.
func gravatarURL(email string, px int) string {
	return "https://gravatar.com/avatar/" + gravatarHash(email) + "?s=" + strconv.Itoa(2*px) + "&d=" + gravatarDefault
}

// avatarURL prefers a picture uploaded to snusnu and falls back to Gravatar.
func avatarURL(userID, email string, hasPicture bool, px int) string {
	if hasPicture {
		return "/profiles/" + url.PathEscape(userID) + "/picture"
	}
	return gravatarURL(email, px)
}

// avatarImg renders a decorative, square, round profile image. Callers must
// only pass users whose identity the page already shows to the viewer.
func avatarImg(userID, email string, hasPicture bool, px int) template.HTML {
	size := strconv.Itoa(px)
	return template.HTML(`<img src="` + template.HTMLEscapeString(avatarURL(userID, email, hasPicture, px)) + `" alt="" width="` + size + `" height="` + size + `" class="rounded-circle object-fit-cover flex-shrink-0" loading="lazy" referrerpolicy="no-referrer">`)
}

// ownerAvatars returns the avatar markup for every user who owns one of the
// listed exports. Only owners already shown on the page are looked up, so the
// map never carries an identity the viewer could not otherwise see.
func (a *App) ownerAvatars(ctx context.Context, exports []store.Export, px int) (map[string]template.HTML, error) {
	avatars := map[string]template.HTML{}
	for _, export := range exports {
		if export.OwnerID == serviceOwnerID {
			continue
		}
		if _, done := avatars[export.OwnerID]; done {
			continue
		}
		var email string
		var picture int
		err := a.DB.Row(ctx, "SELECT email,CASE WHEN picture IS NULL THEN 0 ELSE 1 END FROM users WHERE id=?", export.OwnerID).Scan(&email, &picture)
		if errors.Is(err, sql.ErrNoRows) {
			avatars[export.OwnerID] = ""
			continue
		}
		if err != nil {
			return nil, err
		}
		avatars[export.OwnerID] = avatarImg(export.OwnerID, email, picture != 0, px)
	}
	return avatars, nil
}
