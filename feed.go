package innoid

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// Events reads the event feed after the given id (Inno-Mart products only,
// with the client secret). It returns the events and the id to ask after next.
func (c *Client) Events(ctx context.Context, after int64) ([]Event, int64, error) {
	var out struct {
		Events []struct {
			ID      int64           `json:"id"`
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		} `json:"events"`
		Next int64 `json:"next"`
	}
	if err := c.getJSON(ctx, "/events?after="+strconv.FormatInt(after, 10), &out); err != nil {
		return nil, after, err
	}
	events := make([]Event, 0, len(out.Events))
	for _, e := range out.Events {
		var sub struct {
			Sub string `json:"sub"`
		}
		_ = json.Unmarshal(e.Payload, &sub)
		events = append(events, Event{ID: e.ID, Type: e.Type, Subject: sub.Sub, Payload: e.Payload})
	}
	return events, out.Next, nil
}

// Organization is a company's profile and branding, for a company that
// uses this product.
type Organization struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	LegalName  *string        `json:"legal_name"`
	INN        *string        `json:"inn"`
	Requisites map[string]any `json:"requisites"`
	Phone      *string        `json:"phone"`
	Email      *string        `json:"email"`
	Address    *string        `json:"address"`
	Logo       *string        `json:"logo"`
	Branding   map[string]any `json:"branding"`
	Disabled   bool           `json:"disabled"`
}

// Organization reads a company by its org_id.
func (c *Client) Organization(ctx context.Context, id string) (*Organization, error) {
	var o Organization
	if err := c.getJSON(ctx, "/organizations/"+url.PathEscape(id), &o); err != nil {
		return nil, err
	}
	return &o, nil
}

func (c *Client) getJSON(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.Issuer+path, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(c.cfg.ClientSecret))
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("innoid: GET %s: HTTP %d", path, res.StatusCode)
	}
	return json.NewDecoder(res.Body).Decode(v)
}

// Watcher polls the feed and remembers ended sessions and shut accounts,
// so a product can refuse them at once without waiting for tokens to run out.
type Watcher struct {
	Client *Client
	// Every is the polling interval; 10 s when zero.
	Every time.Duration
	// OnEvent, when set, sees every event in order.
	OnEvent func(context.Context, Event)

	mu       sync.RWMutex
	after    int64
	sessions map[string]time.Time
	users    map[string]time.Time
}

// Revoked reports whether the session or its person was signed out in Inno ID.
func (w *Watcher) Revoked(sid, sub string) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	_, s := w.sessions[sid]
	_, u := w.users[sub]
	return (sid != "" && s) || (sub != "" && u)
}

// Run polls until ctx ends. Start it once per instance: go w.Run(ctx).
func (w *Watcher) Run(ctx context.Context) {
	every := w.Every
	if every == 0 {
		every = 10 * time.Second
	}
	w.mu.Lock()
	if w.sessions == nil {
		w.sessions, w.users = map[string]time.Time{}, map[string]time.Time{}
	}
	w.mu.Unlock()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		w.poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (w *Watcher) poll(ctx context.Context) {
	events, next, err := w.Client.Events(ctx, w.after)
	if err != nil {
		slog.WarnContext(ctx, "innoid: feed", "error", err)
		return
	}
	now := time.Now()
	w.mu.Lock()
	for _, e := range events {
		switch e.Type {
		case SessionRevoked:
			var p struct {
				SID string `json:"sid"`
			}
			if e.Decode(&p) == nil && p.SID != "" {
				w.sessions[p.SID] = now
			}
		case UserDisabled, UserDeleted:
			if e.Subject != "" {
				w.users[e.Subject] = now
			}
		}
	}
	// Forget what is older than any token could be.
	for k, at := range w.sessions {
		if now.Sub(at) > 31*24*time.Hour {
			delete(w.sessions, k)
		}
	}
	w.after = next
	w.mu.Unlock()
	if w.OnEvent != nil {
		for _, e := range events {
			w.OnEvent(ctx, e)
		}
	}
}
