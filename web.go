package innoid

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// PendingCookie keeps the sign-in between the redirect and the callback.
const PendingCookie = "innoid_pending"

// Begin redirects the browser to Inno ID and remembers the sign-in in a
// short HttpOnly cookie. returnTo is a local path to come back to.
func (c *Client) Begin(w http.ResponseWriter, r *http.Request, returnTo string, opts ...AuthOption) {
	target, p := c.AuthURL(opts...)
	if strings.HasPrefix(returnTo, "/") && !strings.HasPrefix(returnTo, "//") {
		p.Return = returnTo
	}
	raw, _ := json.Marshal(p)
	http.SetCookie(w, &http.Cookie{
		Name: PendingCookie, Value: base64.RawURLEncoding.EncodeToString(raw), Path: "/",
		MaxAge: int((10 * time.Minute).Seconds()), HttpOnly: true, Secure: r.TLS != nil || isHTTPS(c.cfg.RedirectURL),
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, target, http.StatusFound)
}

// Finish handles the callback: it checks the cookie Begin set, exchanges the
// code and returns the tokens, the person and where to go next.
func (c *Client) Finish(w http.ResponseWriter, r *http.Request) (*Tokens, *Claims, string, error) {
	var p Pending
	if ck, err := r.Cookie(PendingCookie); err == nil {
		if raw, err := base64.RawURLEncoding.DecodeString(ck.Value); err == nil {
			_ = json.Unmarshal(raw, &p)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: PendingCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	tokens, claims, err := c.Exchange(r.Context(), r.URL.Query(), p)
	next := p.Return
	if next == "" {
		next = "/"
	}
	return tokens, claims, next, err
}

func isHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https"
}
