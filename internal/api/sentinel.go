package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

type sentinelState struct {
	digest [32]byte
	until  time.Time
}

func (s *Server) sentinelRoutes() {
	var mu sync.Mutex
	states := map[int64]sentinelState{}
	s.on("POST /sentinel/push", "", func(c *Ctx) (int, any) {
		token := strings.TrimPrefix(c.R.Header.Get("Authorization"), "Bearer ")
		if token == "" {
			c.Fail(401, "Unauthorized")
		}
		decoded, err := c.DB.Crypt().Decrypt(token)
		_, payload, found := strings.Cut(decoded, ":\"")
		var auth struct {
			UUID string `json:"server_uuid"`
		}
		if err != nil || !found || json.Unmarshal([]byte(strings.TrimSuffix(payload, "\";")), &auth) != nil || auth.UUID == "" {
			c.W.Header().Set("Retry-After", "3600")
			c.Fail(401, "Invalid token")
		}
		host := c.DB.ByUUID("servers", auth.UUID)
		if host == nil {
			c.W.Header().Set("Retry-After", "86400")
			c.Fail(410, "Server not found")
		}

		if !app.Functional(c.DB, host) {
			server.SetSentinelProblem(c.App, host, "This server is marked unreachable or unusable.")
			c.W.Header().Set("Retry-After", "300")
			c.Fail(401, "Server is not functional")
		}
		if subtle.ConstantTimeCompare([]byte(app.SettingsOf(c.DB, host).Str("sentinel_token")), []byte(token)) != 1 {
			server.SetSentinelProblem(c.App, host, "The Sentinel token does not match this server.")
			c.Fail(401, "Unauthorized")
		}
		switch c.In["containers"].(type) {
		case []any, map[string]any:
		default:
			server.SetSentinelProblem(c.App, host, "Lighter rejected the push: the payload is not valid.")
		}
		c.Check(nil, valid.Rules{"containers": {"present", "array"}})
		server.SetSentinelProblem(c.App, host, "")
		containers, _ := c.In["containers"].([]any)
		snapshot, _ := c.In["snapshot"].(map[string]any)
		complete := snapshot["complete"] != false
		now := store.Now()
		c.DB.Update(host, map[string]any{"sentinel_updated_at": now, "sentinel_waiting_since": nil})
		server.ReportSentinelVersion(c.App, host, c.R.Header.Get("X-Sentinel-Version"))
		var summary []string
		for _, item := range containers {
			v, _ := item.(map[string]any)
			b, _ := json.Marshal([]any{v["name"], v["state"], v["health_status"], v["restart_count"]})
			summary = append(summary, string(b))
		}
		slices.Sort(summary)
		digest := sha256.Sum256([]byte(fmt.Sprint(complete, summary)))
		mu.Lock()
		defer mu.Unlock()
		state := states[host.ID()]
		if state.digest != digest || !state.until.After(now) {
			disk, _ := c.In["filesystem_usage_root"].(map[string]any)
			c.Jobs.Push("push_server_update", map[string]any{"server": host.ID(), "containers": containers, "complete": complete, "percentage": disk["used_percentage"]})
			states[host.ID()] = sentinelState{digest, now.Add(5 * time.Minute)}
		}
		return 200, msg("ok")
	}).noAuth = true
}
