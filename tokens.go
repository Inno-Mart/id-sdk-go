package innoid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/coreos/go-oidc/v3/oidc"
)

const backchannelEvent = "http://schemas.openid.net/event/backchannel-logout"

// EventPrefix starts the type of every event Inno ID sends.
const EventPrefix = "https://id.innomart.uz/events/"

// Event types, see Event.Type.
const (
	SessionRevoked      = "session.revoked"      // {sid, sub, reason}
	UserUpdated         = "user.updated"         // {sub, name, picture, …}
	UserDisabled        = "user.disabled"        // {sub}
	UserDeleted         = "user.deleted"         // {sub}
	MembershipCreated   = "membership.created"   // {sub, org_id, role, apps}
	MembershipUpdated   = "membership.updated"   // {membership_id, role}
	MembershipDeleted   = "membership.deleted"   // {sub, org_id}
	OrganizationUpdated = "organization.updated" // company profile
	OrganizationDeleted = "organization.deleted" // {org_id}
	AppRevoked          = "app.revoked"          // {sub, client_id}
)

// LogoutToken is an OIDC back-channel logout: end the product's session
// with SessionID, or every session of Subject when SessionID is empty.
type LogoutToken struct {
	Subject   string
	SessionID string
}

// Event is one change in Inno ID that the product may care about.
type Event struct {
	ID      int64           `json:"id"`
	Type    string          `json:"type"`
	Subject string          `json:"sub,omitempty"`
	Payload json.RawMessage `json:"payload"`
}

// Decode reads the payload into v.
func (e Event) Decode(v any) error { return json.Unmarshal(e.Payload, v) }

type securityToken struct {
	Subject string                     `json:"sub"`
	SID     string                     `json:"sid"`
	Nonce   string                     `json:"nonce"`
	EventID int64                      `json:"event_id"`
	Events  map[string]json.RawMessage `json:"events"`
}

func (c *Client) verifySET(ctx context.Context, raw string) (*securityToken, error) {
	v := c.provider.Verifier(&oidc.Config{ClientID: c.cfg.ClientID, SupportedSigningAlgs: []string{oidc.ES256}})
	t, err := v.Verify(oidc.ClientContext(ctx, c.http), raw)
	if err != nil {
		return nil, err
	}
	var st securityToken
	if err := t.Claims(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

// VerifyLogoutToken checks a back-channel logout_token.
func (c *Client) VerifyLogoutToken(ctx context.Context, raw string) (*LogoutToken, error) {
	st, err := c.verifySET(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("innoid: logout_token: %w", err)
	}
	if _, ok := st.Events[backchannelEvent]; !ok || st.Nonce != "" || (st.Subject == "" && st.SID == "") {
		return nil, errors.New("innoid: logout_token: not a logout token")
	}
	return &LogoutToken{Subject: st.Subject, SessionID: st.SID}, nil
}

// VerifyEventToken checks an event_token from the events webhook.
func (c *Client) VerifyEventToken(ctx context.Context, raw string) (*Event, error) {
	st, err := c.verifySET(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("innoid: event_token: %w", err)
	}
	for kind, payload := range st.Events {
		if len(kind) > len(EventPrefix) && kind[:len(EventPrefix)] == EventPrefix {
			return &Event{ID: st.EventID, Type: kind[len(EventPrefix):], Subject: st.Subject, Payload: payload}, nil
		}
	}
	return nil, errors.New("innoid: event_token: no event")
}

// BackchannelHandler serves the client's back-channel logout URI: fn ends
// the product's sessions. Inno ID retries until it gets 200.
func (c *Client) BackchannelHandler(fn func(context.Context, LogoutToken) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		lt, err := c.VerifyLogoutToken(r.Context(), r.PostFormValue("logout_token"))
		if err != nil {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		if err := fn(r.Context(), *lt); err != nil {
			http.Error(w, "", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}

// EventsHandler serves the client's events webhook URI. Events may come
// twice or out of order: use Event.ID to skip what you have seen.
func (c *Client) EventsHandler(fn func(context.Context, Event) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e, err := c.VerifyEventToken(r.Context(), r.PostFormValue("event_token"))
		if err != nil {
			http.Error(w, "", http.StatusBadRequest)
			return
		}
		if err := fn(r.Context(), *e); err != nil {
			http.Error(w, "", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}
