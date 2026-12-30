package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/store"
)

func hash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// NewToken returns the part of an API token after "<id>|".
func NewToken() string {
	random := app.Secret(40)
	return random + fmt.Sprintf("%08x", crc32.ChecksumIEEE([]byte(random)))
}

// CreateToken stores a token and returns its text, which cannot be read again later.
func CreateToken(db *store.DB, user, team int64, name string, abilities []string, extra map[string]any) (string, *store.Row) {
	secret := NewToken()
	row := db.New("personal_access_tokens", map[string]any{"tokenable_type": app.Class("users"), "tokenable_id": user, "team_id": team, "name": name, "abilities": abilities, "token": hash(secret)}, extra)
	db.Save(row)
	return strconv.FormatInt(row.ID(), 10) + "|" + secret, row
}

func findToken(db *store.DB, bearer string) *store.Row {
	id, secret, ok := strings.Cut(bearer, "|")
	if !ok {
		return db.One("personal_access_tokens", "token = ?", hash(bearer))
	}
	t := db.Find("personal_access_tokens", id)
	if t == nil || subtle.ConstantTimeCompare([]byte(t.Str("token")), []byte(hash(secret))) != 1 {
		return nil
	}
	return t
}

func can(token *store.Row, ability string) bool {
	list := token.List("abilities")
	return slices.Contains(list, any("*")) || slices.Contains(list, any(ability))
}

const exceedsAccess = "This API token has more access than you have in this team. Revoke it and create a new token."

// authenticate finds the user and the team of the token.
func (s *Server) authenticate(c *Ctx, bearer string) (int, any) {
	var token *store.Row
	if bearer != "" {
		token = findToken(s.App.DB, bearer)
	}
	if token == nil || !token.Null("paused_at") || !token.Null("expires_at") && token.Time("expires_at").Before(store.Now()) {
		c.Audit("api.auth.unauthenticated", map[string]any{"reason": "Unauthenticated."}, "warning")
		return 401, msg("Unauthenticated.")
	}
	user := s.App.DB.Find("users", token.Int("tokenable_id"))
	if user == nil {
		return 401, msg("Unauthenticated.")
	}
	c.Actor.User, c.Actor.Token = user, token
	c.Team = token.Int("team_id")
	s.used.mark(token.ID())
	if token.Null("team_id") || !c.Actor.Member(c.Team) {
		return 401, msg("Invalid token.")
	}
	if !s.withinAccess(c.Actor, c.Team) {
		c.Audit("api.auth.token_exceeds_access", map[string]any{"token_id": token.ID(), "team_id": c.Team, "abilities": token.List("abilities")}, "warning")
		return 403, msg(exceedsAccess)
	}
	return 0, nil
}

// withinAccess checks that the token cannot do more than its owner, also after the owner lost access.
func (s *Server) withinAccess(a *access.Actor, team int64) bool {
	if a.Admin(team) {
		return true
	}
	abilities := a.Token.List("abilities")
	levels := access.ParseLevels(abilities)
	unique := map[any]bool{}
	for _, v := range abilities {
		unique[v] = true
	}
	if len(levels) != len(unique) {
		return false
	}
	grants, limited := access.TokenGrants(a.Token)
	if !limited {
		grants = []access.Grant{{Scope: "team", Levels: levels}}
	}
	return a.Holds(team, grants)
}

// scopedRoutes are the first path segments that a token or member with limited access can use.
var scopedRoutes = []string{"applications", "services", "databases", "projects", "deploy", "deployments", "resources", "version", "vulnerabilities"}

func (s *Server) authorize(c *Ctx, rt *route) (int, any) {
	settings := s.Settings()
	if !rt.anyState && !settings.Bool("is_api_enabled") {
		return 403, map[string]any{"success": false, "message": "API is disabled."}
	}
	if allowed := strings.TrimSpace(settings.Str("allowed_ips")); allowed != "" && allowed != "0.0.0.0" && !InList(s.ClientIP(c.R), allowed) {
		return 403, map[string]any{"success": false, "message": "You are not allowed to access the API."}
	}
	token := c.Actor.Token
	whole := c.Actor.WholeTeam(c.Team)
	c.MaybeSensitive = can(token, "root") || can(token, "read:sensitive")
	c.Sensitive = c.MaybeSensitive && c.Actor.Admin(c.Team)
	c.ServerSensitive = c.Sensitive && whole
	if !whole && !slices.Contains(scopedRoutes, rt.parts[0]) {
		c.Audit("api.auth.scope_denied", map[string]any{"token_id": token.ID(), "path": strings.Trim(c.R.URL.Path, "/")}, "warning")
		return 403, msg("This API token is limited to selected projects, environments, or resources, so it cannot use this endpoint.")
	}
	if can(token, "root") {
		return 0, nil
	}
	if slices.ContainsFunc(rt.ability, func(a string) bool { return can(token, a) }) || len(rt.ability) == 0 {
		return 0, nil
	}
	c.Audit("api.auth.ability_denied", map[string]any{"required_abilities": rt.ability, "token_id": token.ID(), "reason": "Invalid ability provided."}, "warning")
	return 403, msg("Missing required permissions: " + strings.Join(rt.ability, ", "))
}

// CanReadSecrets tells whether the answer can have the secrets of this resource.
func (c *Ctx) CanReadSecrets(resource *store.Row) bool {
	return c.Sensitive || resource != nil && c.MaybeSensitive && c.Actor.Allow("viewSensitive", resource)
}

var blockTimes = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute}

// countFailure blocks a client that fails too often, longer each time.
func (s *Server) countFailure(key string, c *Ctx, status int) {
	if n, _ := s.Limits.Hit(key, time.Minute); n < s.FailedLimit {
		return
	}
	strikes, _ := s.Limits.Hit(key+":strikes", time.Hour)
	s.Limits.Hit(key+":blocked", blockTimes[min(strikes, len(blockTimes))-1])
	s.Limits.Clear(key)
	if t := c.Actor.Token; t != nil && s.Limits.Once("token-failing:"+strconv.FormatInt(t.ID(), 10), 24*time.Hour) && s.TokenFailing != nil {
		s.TokenFailing(t, c.R.Method+" /"+strings.Trim(c.R.URL.Path, "/")+" → "+strconv.Itoa(status))
	}
}

// InList tells whether the address is in a comma-separated list of addresses and networks.
func InList(ip, list string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "0.0.0.0" {
			return true
		}
		if p, err := netip.ParsePrefix(item); err == nil && p.Contains(addr) {
			return true
		}
		if a, err := netip.ParseAddr(item); err == nil && a.Unmap() == addr {
			return true
		}
	}
	return false
}

// localNetworks are the networks of this machine or container. A proxy on them can set X-Forwarded-For.
var localNetworks = sync.OnceValue(func() []netip.Prefix {
	out := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Bits() > 0 {
			out = append(out, p.Masked())
		}
	}
	return out
})

func (s *Server) ClientIP(r *http.Request) string { return ClientIP(r) }

// ClientIP returns the address of the client, behind a local reverse proxy too.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	trusted := func(a netip.Addr) bool {
		return slices.ContainsFunc(localNetworks(), func(p netip.Prefix) bool { return p.Contains(a) })
	}
	peer = peer.Unmap()
	if trusted(peer) {
		// The last address that is not one of our proxies is the client.
		hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		for _, hop := range slices.Backward(hops) {
			a, err := netip.ParseAddr(strings.TrimSpace(hop))
			if err != nil {
				break
			}
			peer = a.Unmap()
			if !trusted(peer) {
				break
			}
		}
	}
	return peer.String()
}

// lastUsed collects the use of tokens, so that a read request writes nothing to the disk.
type lastUsed struct {
	mu   sync.Mutex
	seen map[int64]time.Time
}

func (l *lastUsed) mark(token int64) {
	l.mu.Lock()
	if l.seen == nil {
		l.seen = map[int64]time.Time{}
	}
	l.seen[token] = store.Now()
	l.mu.Unlock()
}

func (s *Server) storeUsage() {
	for range time.Tick(time.Minute) {
		s.FlushUsage()
	}
}

// FlushUsage stores when the tokens were last used. It runs each minute and when the process ends.
func (s *Server) FlushUsage() {
	s.used.mu.Lock()
	seen := s.used.seen
	s.used.seen = nil
	s.used.mu.Unlock()
	if len(seen) == 0 {
		return
	}
	s.App.DB.Tx(func(d *store.DB) error {
		for id, at := range seen {
			d.Exec("UPDATE personal_access_tokens SET last_used_at = ? WHERE id = ?", at, id)
		}
		return nil
	})
}
