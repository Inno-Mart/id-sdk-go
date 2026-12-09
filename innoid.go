// Package innoid signs people in to an Inno-Mart product with Inno ID
// (OpenID Connect, PKCE, ES256) and keeps the product in step with it:
// back-channel logout, signed event webhooks and the event feed.
//
//	id, err := innoid.New(ctx, innoid.Config{
//		Issuer:       "https://id.innomart.uz",
//		ClientID:     "lync",
//		ClientSecret: os.Getenv("INNOID_SECRET"),
//		RedirectURL:  "https://lync.innomart.uz/auth/callback",
//	})
package innoid

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// DefaultIssuer is the production Inno ID.
const DefaultIssuer = "https://id.innomart.uz"

// Config describes the product as registered in Inno ID.
type Config struct {
	// Issuer is Inno ID's address; DefaultIssuer when empty.
	Issuer string
	// ClientID and ClientSecret come from the admin (products) or the
	// developer cabinet (external apps). Public clients have no secret.
	ClientID     string
	ClientSecret string
	// RedirectURL must be one of the client's redirect URIs.
	RedirectURL string
	// Scopes default to openid, profile, email, phone and offline_access.
	Scopes []string
	// Organization asks which company the person works in (scope orgs):
	// for products that only work inside a company, like Inno-CRM.
	Organization bool
	// HTTPClient is used for every call to Inno ID; http.DefaultClient when nil.
	HTTPClient *http.Client
}

// Client talks to one Inno ID for one product.
type Client struct {
	cfg        Config
	provider   *oidc.Provider
	oauth      oauth2.Config
	verifier   *oidc.IDTokenVerifier
	endSession string
	revocation string
	http       *http.Client
}

// New reads Inno ID's discovery document and its signing keys.
func New(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Issuer == "" {
		cfg.Issuer = DefaultIssuer
	}
	cfg.Issuer = strings.TrimRight(cfg.Issuer, "/")
	if cfg.ClientID == "" {
		return nil, errors.New("innoid: ClientID is required")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	ctx = oidc.ClientContext(ctx, hc)
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("innoid: discovery: %w", err)
	}
	var extra struct {
		EndSession string `json:"end_session_endpoint"`
		Revocation string `json:"revocation_endpoint"`
	}
	if err := provider.Claims(&extra); err != nil {
		return nil, fmt.Errorf("innoid: discovery: %w", err)
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email", "phone", oidc.ScopeOfflineAccess}
	}
	if cfg.Organization && !contains(scopes, "orgs") {
		scopes = append(scopes, "orgs")
	}
	return &Client{
		cfg:      cfg,
		provider: provider,
		oauth: oauth2.Config{
			ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.RedirectURL,
			Endpoint: provider.Endpoint(), Scopes: scopes,
		},
		verifier:   provider.Verifier(&oidc.Config{ClientID: cfg.ClientID, SupportedSigningAlgs: []string{oidc.ES256}}),
		endSession: extra.EndSession,
		revocation: extra.Revocation,
		http:       hc,
	}, nil
}

// Pending is what the product keeps between the redirect to Inno ID and the
// callback (a short-lived cookie or the session). Verifier is a secret.
type Pending struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	// Return is where to send the person after signing in.
	Return string `json:"return,omitempty"`
}

// AuthOption changes the sign-in request.
type AuthOption func(url.Values)

// WithOrganization picks the company in advance and brands the sign-in page.
func WithOrganization(orgID string) AuthOption {
	return func(v url.Values) { v.Set("org_hint", orgID) }
}

// WithPrompt is none (silent SSO), login (sign in again), consent or select_account.
func WithPrompt(prompt string) AuthOption { return func(v url.Values) { v.Set("prompt", prompt) } }

// WithLoginHint fills the phone or email on the sign-in page.
func WithLoginHint(hint string) AuthOption { return func(v url.Values) { v.Set("login_hint", hint) } }

// WithLocale shows Inno ID in uz or ru.
func WithLocale(locale string) AuthOption { return func(v url.Values) { v.Set("ui_locales", locale) } }

// WithMaxAge asks for a sign-in no older than this.
func WithMaxAge(d time.Duration) AuthOption {
	return func(v url.Values) { v.Set("max_age", fmt.Sprint(int(d.Seconds()))) }
}

// AuthURL is where to send the person to sign in, with PKCE (S256).
func (c *Client) AuthURL(opts ...AuthOption) (string, Pending) {
	p := Pending{State: random(24), Nonce: random(24), Verifier: oauth2.GenerateVerifier()}
	extra := url.Values{}
	for _, o := range opts {
		o(extra)
	}
	params := []oauth2.AuthCodeOption{oidc.Nonce(p.Nonce), oauth2.S256ChallengeOption(p.Verifier)}
	for k := range extra {
		params = append(params, oauth2.SetAuthURLParam(k, extra.Get(k)))
	}
	return c.oauth.AuthCodeURL(p.State, params...), p
}

// Tokens are what Inno ID issued. Keep RefreshToken server-side only.
type Tokens struct {
	AccessToken  string
	RefreshToken string
	IDToken      string
	Expiry       time.Time
}

// ErrState means the callback does not belong to this browser's sign-in.
var ErrState = errors.New("innoid: state mismatch")

// CallbackError is the error Inno ID sent back, e.g. login_required after
// prompt=none or access_denied.
type CallbackError struct{ Code, Description string }

func (e *CallbackError) Error() string { return "innoid: " + e.Code + ": " + e.Description }

// Exchange finishes the sign-in from the callback's query.
func (c *Client) Exchange(ctx context.Context, query url.Values, p Pending) (*Tokens, *Claims, error) {
	if code := query.Get("error"); code != "" {
		return nil, nil, &CallbackError{Code: code, Description: query.Get("error_description")}
	}
	if p.State == "" || query.Get("state") != p.State {
		return nil, nil, ErrState
	}
	tok, err := c.oauth.Exchange(oidc.ClientContext(ctx, c.http), query.Get("code"), oauth2.VerifierOption(p.Verifier))
	if err != nil {
		return nil, nil, fmt.Errorf("innoid: token: %w", err)
	}
	return c.finish(ctx, tok, p.Nonce)
}

// Refresh gets fresh tokens; Inno ID rotates the refresh token every time,
// so store the new one. A reused refresh token revokes the whole family.
func (c *Client) Refresh(ctx context.Context, refreshToken string) (*Tokens, *Claims, error) {
	src := c.oauth.TokenSource(oidc.ClientContext(ctx, c.http), &oauth2.Token{RefreshToken: refreshToken})
	tok, err := src.Token()
	if err != nil {
		return nil, nil, fmt.Errorf("innoid: refresh: %w", err)
	}
	return c.finish(ctx, tok, "")
}

func (c *Client) finish(ctx context.Context, tok *oauth2.Token, nonce string) (*Tokens, *Claims, error) {
	out := &Tokens{AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken, Expiry: tok.Expiry}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return out, nil, nil
	}
	out.IDToken = raw
	claims, err := c.VerifyIDToken(ctx, raw, nonce)
	return out, claims, err
}

// VerifyIDToken checks the signature, issuer, audience, expiry and nonce.
func (c *Client) VerifyIDToken(ctx context.Context, raw, nonce string) (*Claims, error) {
	idt, err := c.verifier.Verify(oidc.ClientContext(ctx, c.http), raw)
	if err != nil {
		return nil, fmt.Errorf("innoid: id_token: %w", err)
	}
	if nonce != "" && idt.Nonce != nonce {
		return nil, errors.New("innoid: id_token: nonce mismatch")
	}
	var cl Claims
	if err := idt.Claims(&cl); err != nil {
		return nil, fmt.Errorf("innoid: id_token: %w", err)
	}
	return &cl, nil
}

// UserInfo reads the profile with an access token.
func (c *Client) UserInfo(ctx context.Context, accessToken string) (*Claims, error) {
	info, err := c.provider.UserInfo(oidc.ClientContext(ctx, c.http), oauth2.StaticTokenSource(&oauth2.Token{AccessToken: accessToken}))
	if err != nil {
		return nil, fmt.Errorf("innoid: userinfo: %w", err)
	}
	var cl Claims
	if err := info.Claims(&cl); err != nil {
		return nil, err
	}
	return &cl, nil
}

// LogoutURL signs the person out of Inno ID too (RP-initiated logout) and
// brings them back to postLogout, which must be registered for the client.
func (c *Client) LogoutURL(idTokenHint, postLogout, state string) string {
	v := url.Values{"client_id": {c.cfg.ClientID}}
	if idTokenHint != "" {
		v.Set("id_token_hint", idTokenHint)
	}
	if postLogout != "" {
		v.Set("post_logout_redirect_uri", postLogout)
	}
	if state != "" {
		v.Set("state", state)
	}
	return c.endSession + "?" + v.Encode()
}

// Revoke ends a refresh or access token, e.g. when the person signs out of
// the product only.
func (c *Client) Revoke(ctx context.Context, token string) error {
	form := url.Values{"token": {token}, "client_id": {c.cfg.ClientID}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.revocation, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.cfg.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(c.cfg.ClientSecret))
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("innoid: revoke: HTTP %d", res.StatusCode)
	}
	return nil
}

// Issuer is Inno ID's address, e.g. for the account menu script.
func (c *Client) Issuer() string { return c.cfg.Issuer }

func random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
