# Inno ID для Go

Вход через Inno ID (OpenID Connect) для продуктов Inno-Mart и внешних приложений:
код авторизации + PKCE, токены ES256, back-channel logout, вебхуки событий и лента событий.

```sh
go get github.com/Inno-Mart/id-sdk-go
```

## Вход

```go
innoid, err := innoid.New(ctx, innoid.Config{
    ClientID:     os.Getenv("INNOID_CLIENT_ID"),
    ClientSecret: os.Getenv("INNOID_CLIENT_SECRET"), // пусто у публичных клиентов
    RedirectURL:  "https://crm.innomart.uz/auth/innoid/callback",
    Organization: true, // только для продуктов, которые работают внутри компании (CRM)
})

http.HandleFunc("/auth/innoid/login", func(w http.ResponseWriter, r *http.Request) {
    innoid.Begin(w, r, r.URL.Query().Get("next"), innoid.WithOrganization(r.URL.Query().Get("org")))
})

http.HandleFunc("/auth/innoid/callback", func(w http.ResponseWriter, r *http.Request) {
    tokens, person, next, err := innoid.Finish(w, r)
    var ce *innoid.CallbackError
    if errors.As(err, &ce) { /* отменил вход, login_required и т.п. */ }
    // person.Subject — постоянный id человека; person.SessionID — его сессия в Inno ID.
    // person.OrgID, person.Roles, person.Can("members") — компания и права (если Organization: true).
    // person.Impersonated() — вошёл администратор Inno ID от имени человека (claim act).
    // tokens.RefreshToken храните только на сервере: он меняется при каждом обновлении.
    http.Redirect(w, r, next, http.StatusFound)
})
```

Без `Begin`/`Finish`: `AuthURL()` возвращает адрес и `Pending` (сохраните в сессии), `Exchange(ctx, query, pending)` завершает вход.

Выход: `Revoke(ctx, refreshToken)` и редирект на `LogoutURL(idToken, postLogoutURL, state)`.

## Когда Inno ID завершает сессию

```go
// Back-channel logout URI клиента. Inno ID повторяет, пока не получит 200.
http.Handle("/auth/innoid/backchannel", innoid.BackchannelHandler(func(ctx context.Context, t innoid.LogoutToken) error {
    if t.SessionID != "" { return sessions.EndBySID(ctx, t.SessionID) }
    return sessions.EndAllOf(ctx, t.Subject)
}))

// Вебхук событий (только продукты Inno-Mart). События могут прийти дважды: пропускайте известные e.ID.
http.Handle("/auth/innoid/events", innoid.EventsHandler(func(ctx context.Context, e innoid.Event) error {
    switch e.Type {
    case innoid.UserUpdated: // e.Decode(&profile)
    case innoid.UserDisabled, innoid.UserDeleted:
    case innoid.MembershipDeleted:
    }
    return nil
}))
```

Вместо вебхука можно читать ленту: `Events(ctx, after)` или фоновый `Watcher`, который помнит
отозванные сессии и заблокированных людей:

```go
w := &innoid.Watcher{Client: innoid}
go w.Run(ctx)
if w.Revoked(sid, sub) { /* выйти */ }
```

Профиль и брендинг компании: `Organization(ctx, orgID)`.

## Компания нужна не всем

`Organization: true` (scope `orgs`) — только для продуктов, где без компании работать нельзя
(Inno-CRM). Lync и Inno-Mart WA оставляют `false`: человек входит без выбора компании.
