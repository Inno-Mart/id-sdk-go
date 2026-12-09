package innoid

// Claims are what Inno ID says about the person in the ID token or userinfo.
type Claims struct {
	Subject       string `json:"sub"`
	SessionID     string `json:"sid"`
	Name          string `json:"name"`
	GivenName     string `json:"given_name"`
	FamilyName    string `json:"family_name"`
	Picture       string `json:"picture"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Phone         string `json:"phone_number"`
	PhoneVerified bool   `json:"phone_number_verified"`
	Birthdate     string `json:"birthdate"`
	Gender        string `json:"gender"`
	Locale        string `json:"locale"`
	Zoneinfo      string `json:"zoneinfo"`
	AuthTime      int64  `json:"auth_time"`
	// AMR are the ways the person signed in: sms, pwd, otp, hwk, mfa, imp…
	AMR []string `json:"amr"`

	// The company the person works in, for products that ask for one.
	OrgID   string   `json:"org_id"`
	OrgName string   `json:"org_name"`
	Roles   []string `json:"roles"` // owner, admin or member
	// OrgRole is the company's own role (Inno-CRM-style), when it has one.
	OrgRole *OrgRole `json:"org_role"`

	// Actor is set when an Inno ID admin signed in as the person (support).
	Actor *Actor `json:"act"`
}

// OrgRole is a role the company made itself, with what it opens in the company.
type OrgRole struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
}

// Actor is who really acts (RFC 8693).
type Actor struct {
	Subject string `json:"sub"`
}

// Impersonated reports whether an admin is acting as the person.
func (c *Claims) Impersonated() bool { return c.Actor != nil }

// HasRole reports whether the person has the company role owner, admin or member.
func (c *Claims) HasRole(role string) bool { return contains(c.Roles, role) }

// Can reports whether the company role opens the permission; owners and
// admins can do everything.
func (c *Claims) Can(permission string) bool {
	if c.HasRole("owner") || c.HasRole("admin") {
		return true
	}
	return c.OrgRole != nil && contains(c.OrgRole.Permissions, permission)
}
