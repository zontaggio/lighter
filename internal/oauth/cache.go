package oauth

import (
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/jangada/internal/store"
)

// Cache holds the one configured OIDC issuer and its signing keys. It belongs
// to the web server, so changing the provider never shares data across sites.
type Cache struct {
	mu                                sync.Mutex
	issuer, uri                       string
	document                          claims
	keys                              []claims
	expires, keysExpire, refreshAfter time.Time
}

func (c *Cache) discover(p *Provider, issuer string) bool {
	if !strings.HasPrefix(issuer, "https://") || base(issuer) == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := store.Now()
	d := c.document
	fetch := c.issuer != issuer || !now.Before(c.expires)
	if fetch {
		d = nil
		if !p.request(issuer+"/.well-known/openid-configuration", nil, "", &d) {
			return false
		}
	}
	p.issuer, p.authorize, p.token, p.info, p.jwks = str(d, "issuer"), str(d, "authorization_endpoint"), str(d, "token_endpoint"), str(d, "userinfo_endpoint"), str(d, "jwks_uri")
	if strings.TrimRight(p.issuer, "/") != issuer {
		return false
	}
	for _, v := range []string{p.authorize, p.token, p.info, p.jwks} {
		if !strings.HasPrefix(v, "https://") || base(v) == "" {
			return false
		}
	}
	if fetch {
		c.issuer, c.document, c.expires = issuer, d, now.Add(time.Hour)
	}
	return true
}

func (p *Provider) signingKeys(force bool) []claims {
	c := p.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	now := store.Now()
	if !strings.HasPrefix(p.jwks, "https://") || base(p.jwks) == "" {
		return nil
	}
	if c.uri == p.jwks && now.Before(c.keysExpire) && (!force || now.Before(c.refreshAfter)) {
		return c.keys
	}
	var keys struct{ Keys []claims }
	if !p.request(p.jwks, nil, "", &keys) || len(keys.Keys) == 0 {
		return nil
	}
	if c.uri != p.jwks {
		c.refreshAfter = time.Time{}
	}
	c.uri, c.keys, c.keysExpire = p.jwks, keys.Keys, now.Add(6*time.Hour)
	if force {
		c.refreshAfter = now.Add(time.Minute)
	}
	return c.keys
}
