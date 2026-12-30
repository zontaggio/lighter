package web

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/passkey"
	"github.com/zontaggio/jangada/internal/session"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func relyingParty(c *api.Ctx) (string, []string) {
	if !c.Settings().Bool("is_passkey_enabled") {
		return "", nil
	}
	req, err := url.Parse("https://" + strings.ToLower(c.R.Host))
	if err != nil || net.ParseIP(req.Hostname()) != nil {
		return "", nil
	}
	host := req.Hostname()
	for _, raw := range []string{c.Settings().Str("fqdn"), c.App.URL} {
		u, err := url.Parse(strings.ToLower(raw))
		if err != nil || u.Scheme != "https" || u.Hostname() != host {
			continue
		}
		origins := []string{"https://" + u.Host}
		if port := req.Port(); u.Port() == "" && port != "" && port != "443" && port != "80" {
			origins = append(origins, "https://"+req.Host)
		}
		return host, origins
	}
	if host == "localhost" {
		scheme := "http"
		if app.Secure(c.R) {
			scheme = "https"
		}
		return host, []string{scheme + "://" + req.Host}
	}
	return "", nil
}

func (s *Server) passkeyPages() {
	s.page("/profile/passkeys/confirm", func(c *api.Ctx) *Page {
		if !c.SecurityConfirmed() {
			return goTo("/user/confirm-password")
		}
		c.Session.Data = map[string]string{"passkey": "add"}
		s.api.Sessions.Save(c.Session)
		return goTo("/profile")
	})
	s.page("/user/confirm-password", func(c *api.Ctx) *Page {
		p := &Page{Title: "Confirm password", Body: []any{Form{Action: "POST /ui/confirm-password", Submit: "Confirm", Then: "/profile/passkeys/confirm", Fields: []any{Field{Name: "password", Label: "Password", Type: "password", Complete: "current-password"}}}}}
		if canConfirm(c) {
			p.Body = append(p.Body, Button{Label: "Confirm with passkey", Action: "POST /ui/passkeys/confirm", Then: "/profile/passkeys/confirm"})
		}
		return p
	})
	for mode, path := range map[string]string{"register": "/user/passkeys", "confirm": "/passkeys/confirm", "login": "/passkeys/login"} {
		when := api.InSetup
		if mode == "login" {
			when = api.Always
		}
		for method, route := range map[string]string{"GET": path + "/options", "POST": path} {
			s.api.UI(method+" "+route, when, func(c *api.Ctx) (int, any) { return s.passkey(c, mode) })
			s.mux.HandleFunc(method+" "+route, func(w http.ResponseWriter, r *http.Request) {
				if method == "GET" {
					r.Header.Set("X-Requested-With", "Jangada")
				}
				r.URL.Path = "/api/ui" + route
				s.api.ServeHTTP(w, r)
			})
		}
	}
	for _, method := range []string{"PATCH", "DELETE"} {
		s.api.UI(method+" /user/passkeys/{id}", api.InSetup, func(c *api.Ctx) (int, any) {
			key := c.DB.One("passkeys", "user_id=? AND id=?", c.Actor.User.ID(), c.Param("id"))
			if key == nil || !c.Settings().Bool("is_passkey_enabled") {
				c.Fail(404, "Passkey not found.")
			}
			if method == "DELETE" {
				c.NeedPassword()
				c.DB.Delete(key)
				c.Audit("auth.user.passkey_deleted", body{"team_id": c.Team})
			} else {
				checkKeyName(c)
				c.DB.Update(key, c.Only("name"))
			}
			return 200, body{}
		})
	}
}
func checkKeyName(c *api.Ctx) { c.Check(nil, valid.Rules{"name": {"required", "string", "max:255"}}) }
func canConfirm(c *api.Ctx) bool {
	rp, _ := relyingParty(c)
	return rp != "" && c.DB.Exists("passkeys", "user_id=?", c.Actor.User.ID())
}
func (s *Server) passkeySection(c *api.Ctx) Section {
	sec := Section{Title: "Passkeys"}
	rp, _ := relyingParty(c)
	if rp == "" {
		sec.Note = Text("Passkeys need HTTPS on the instance domain, or localhost. An IP address does not work.")
	} else if c.SecurityConfirmed() && c.Session.Data["passkey"] == "add" {
		c.Session.Data = nil
		s.api.Sessions.Save(c.Session)
		sec.Body = append(sec.Body, Form{Action: "POST /ui/user/passkeys", Submit: "Add passkey", Then: "/profile", Done: "Passkey added.", Fields: []any{Field{Name: "name", Label: "Passkey name", Required: true, Max: 255}}})
	} else {
		sec.Body = append(sec.Body, Button{Label: "Add passkey", URL: "/profile/passkeys/confirm"})
	}
	for _, k := range c.DB.All("passkeys", "user_id=? ORDER BY id DESC", c.Actor.User.ID()) {
		path := "/ui/user/passkeys/" + k.Str("id")
		sec.Body = append(sec.Body, Form{Action: "PATCH " + path, Submit: "Rename", Done: "Passkey renamed.", Fields: []any{Field{Name: "name", Label: "Passkey name", Value: k.Str("name"), Max: 255, Required: true}}}, Button{Label: "Delete passkey", Action: "DELETE " + path, Done: "Passkey deleted.", Confirm: &Confirm{Title: "Delete passkey?", Label: "Passkey name", Value: k.Str("name"), Password: true}})
	}
	return sec
}

func (s *Server) passkey(c *api.Ctx, mode string) (int, any) {
	rp, origins := relyingParty(c)
	if rp == "" {
		c.Fail(404, "Passkeys are not available on this address")
	}
	s.tooMany("passkeys:"+app.ClientIP(c.R), 30, time.Minute, "Too Many Attempts.")
	if mode == "register" {
		c.NeedPasswordAlways()
	}
	handle := func(id string) string { return base64.RawURLEncoding.EncodeToString([]byte(s.sign("passkey:" + id))) }
	if c.R.Method == "GET" {
		challenge := app.Secret(44)
		data := map[string]string{"challenge": challenge, "mode": mode, "rp": rp, "until": strconv.FormatInt(store.Now().Unix()+60, 10)}
		o := body{"challenge": challenge, "timeout": 60000, "rpId": rp, "userVerification": "required"}
		if mode != "login" {
			u := c.Actor.User
			keys := []any{}
			for _, k := range c.DB.All("passkeys", "user_id=?", u.ID()) {
				keys = append(keys, body{"type": "public-key", "id": k.Str("credential_id")})
			}
			if mode == "register" {
				o = body{"challenge": challenge, "timeout": 60000, "rp": body{"id": rp, "name": "Jangada"}, "user": body{"id": handle(u.Str("id")), "name": u.Str("email"), "displayName": u.Str("name")}, "attestation": "none", "authenticatorSelection": body{"residentKey": "required", "requireResidentKey": true, "userVerification": "required"}, "excludeCredentials": keys, "pubKeyCredParams": []any{body{"type": "public-key", "alg": -7}, body{"type": "public-key", "alg": -257}, body{"type": "public-key", "alg": -8}}}
			} else {
				o["allowCredentials"] = keys
			}
		}
		if c.Session == nil {
			s.api.Sessions.Start(c.W, c.R, session.Session{User: -1, Team: -1, Data: data})
		} else {
			c.Session.Data = data
			s.api.Sessions.Save(c.Session)
		}
		return 200, body{"options": o}
	}
	fail := func() { panic(app.Invalid("credential", "The passkey could not be verified.")) }
	if c.Session == nil {
		fail()
	}
	d := c.Session.Data
	if d["mode"] != mode || d["rp"] != rp || store.ToInt(d["until"]) <= store.Now().Unix() || !s.Limits.Once("passkey:"+d["challenge"], time.Minute) {
		fail()
	}
	c.Session.Data = nil
	s.api.Sessions.Save(c.Session)
	cred, _ := c.In["credential"].(body)
	id, _ := cred["id"].(string)
	if id == "" || cred["rawId"] != id || cred["type"] != "public-key" {
		fail()
	}
	ceremony := passkey.Ceremony{ID: id, RP: rp, Origins: origins, Challenge: d["challenge"]}
	raw, _ := json.Marshal(cred["response"])
	if json.Unmarshal(raw, &ceremony.Response) != nil {
		fail()
	}
	if mode == "register" {
		checkKeyName(c)
		key, count := ceremony.Register()
		if key == "" || c.DB.Exists("passkeys", "credential_id=?", id) {
			fail()
		}
		c.DB.Create("passkeys", body{"user_id": c.Actor.User.ID(), "name": c.Str("name"), "credential_id": id, "credential": body{"key": key, "count": int64(count)}})
		c.Audit("auth.user.passkey_registered", body{"team_id": c.Team})
		return 201, body{}
	}
	k := c.DB.One("passkeys", "credential_id=?", id)
	if k == nil || mode == "login" && ceremony.Response.UserHandle == "" || mode == "confirm" && k.Int("user_id") != c.Actor.User.ID() {
		fail()
	}
	saved := k.Map("credential")
	before := store.ToInt(saved["count"])
	count, ok := ceremony.Verify(store.String(saved["key"]), handle(k.Str("user_id")), uint32(before))
	if !ok || c.DB.Exec("UPDATE passkeys SET credential=json_set(credential,'$.count',?),last_used_at=?,updated_at=? WHERE id=? AND json_extract(credential,'$.count')=?", int64(count), store.Now(), store.Now(), k.ID(), before) != 1 {
		fail()
	}
	c.Audit("auth.user.passkey_verified", body{"actor_id": k.Int("user_id"), "team_id": c.Team})
	if mode == "login" {
		return s.enterAs(c, c.DB.Find("users", k.Int("user_id")), "")
	}
	confirmed(c)
	return 200, body{}
}
