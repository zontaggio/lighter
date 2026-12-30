package account

import (
	"errors"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/oauth"
	"github.com/zontaggio/jangada/internal/store"
)

// OAuth binds a provider subject once. A later email change never moves that identity.
func OAuth(a *app.App, db *store.DB, r *store.Row, i *oauth.Identity) (*store.Row, string) {
	name := r.Str("provider")
	required := r.Bool("require_email_verified")
	if name == "oidc" && required && !i.Verified {
		return nil, "unverified"
	}
	var u *store.Row
	notice := ""
	must(db.Tx(func(d *store.DB) error {
		values := map[string]any{"email": i.Email, "raw_claims": i.Raw, "last_login_at": store.Now()}
		if link := d.One("oauth_identities", "provider = ? AND issuer = ? AND provider_user_id = ?", name, i.Issuer, i.Subject); link != nil {
			d.Update(link, values)
			u = d.Find("users", link.Int("user_id"))
			return nil
		}
		u = d.One("users", "email = ?", i.Email)
		if u != nil {
			required = name == "oidc" || !u.Bool("created_before_oauth_identities") || !u.Blank("password")
		}
		if required && !i.Verified {
			notice = "unverified"
			return nil
		}
		event := "auth.user.oauth_identity_linked"
		if u != nil {
			if SSO(d, u) {
				notice = "linked"
				return nil
			}
			invited := u.Bool("created_by_invitation")
			if invited && !unused(d, u) {
				notice = "used"
				return nil
			}
			if invited || u.ID() != 0 && !u.Blank("password") && u.Null("email_verified_at") {
				d.Update(u, map[string]any{"password": nil, "email_verified_at": store.Now(), "created_by_invitation": false, "force_password_reset": false})
				HandOver(a, d, u, "sso_identity_linked")
			}
			if name != "oidc" && u.Bool("created_before_oauth_identities") {
				d.Update(u, map[string]any{"created_before_oauth_identities": false})
			}
		} else {
			if !r.Bool("allow_registration") && !d.Find("instance_settings", 0).Bool("is_registration_enabled") {
				notice = "registration"
				return nil
			}
			event = "auth.user.registered"
			if r.Bool("auto_join_root_team") && d.Exists("users", "1") {
				if d.Find("teams", 0) == nil {
					notice = "oauth"
					return nil
				}
				// Skip the personal team created by the user hook.
				d.Exec("INSERT INTO users (name,email,password,created_at,updated_at) VALUES (?,?,?,?,?)", i.Name, i.Email, app.HashPassword(app.Secret(64)), store.Now(), store.Now())
				u = d.One("users", "email = ?", i.Email)
				addMember(d, 0, u.ID(), "member", nil)
			} else {
				u = Create(a, d, i.Name, i.Email, app.Secret(64))
			}
		}
		values["provider"], values["issuer"], values["provider_user_id"], values["user_id"] = name, i.Issuer, i.Subject, u.ID()
		d.Create("oauth_identities", values)
		auditOAuth(a, d, u, event, name, i.Issuer)
		return nil
	}))
	if notice == "" && u.Null("two_factor_confirmed_at") {
		auditOAuth(a, db, u, "auth.user.oauth_login_succeeded", name, i.Issuer)
	}
	return u, notice
}

func auditOAuth(a *app.App, d *store.DB, u *store.Row, event, provider, issuer string) {
	team := d.Value("SELECT team_id FROM team_user WHERE user_id = ? ORDER BY team_id = ? DESC, team_id LIMIT 1", u.ID(), u.Get("current_team_id"))
	ctx := map[string]any{"team_id": team, "resource": "user", "user_name": u.Str("name"), "actor_id": u.ID(), "actor_name": u.Str("name"), "actor_email": u.Str("email"), "provider": provider}
	if event == "auth.user.registered" {
		ctx["via"] = "oauth"
	} else if event == "auth.user.oauth_identity_linked" {
		ctx["issuer"] = issuer
	}
	a.Audit(d, event, ctx)
}

// AllowSSOLink is the operator-assisted handover for a used invitation account.
func AllowSSOLink(a *app.App, email string, confirm func(string) bool) error {
	email = strings.ToLower(strings.TrimSpace(email))
	u := a.DB.One("users", "email=?", email)
	if u == nil {
		return errors.New("No account has this email address.")
	}
	unavailable := errors.New("An invitation did not create this account, or SSO can link it already.")
	if !u.Bool("created_by_invitation") {
		return unavailable
	}
	if !confirm(email) {
		return errors.New("Cancelled.")
	}
	return a.DB.Tx(func(d *store.DB) error {
		u = d.One("users", "id=? AND email=? AND created_by_invitation=1", u.ID(), email)
		if u == nil {
			return unavailable
		}
		d.Update(u, map[string]any{"password": nil, "force_password_reset": false, "created_by_invitation": false})
		HandOver(a, d, u, "sso_link_allowed")
		a.Audit(d, "cli.user.sso_link_allowed", map[string]any{"resource": "user", "target_user_id": u.ID(), "target_user_email": email})
		return nil
	})
}
