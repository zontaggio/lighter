package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/valid"
)

func (s *Server) otherRoutes() {
	post := func(c *Ctx) (int, any) {
		c.W.Header().Set("Allow", "POST")
		return 405, msg("This endpoint has changed to a POST request.")
	}
	s.on("GET /disable", "write", post).anyState = true
	s.on("POST /disable", "write", instanceSwitch("is_api_enabled", false, "api.instance.disabled", "api.instance.disable_denied", "disable the API", "API disabled.")).anyState = true
	s.on("POST /mcp/enable", "write", instanceSwitch("is_mcp_server_enabled", true, "api.mcp.enabled", "api.mcp.enable_denied", "enable the MCP server", "MCP server enabled.")).anyState = true
	s.on("POST /mcp/disable", "write", instanceSwitch("is_mcp_server_enabled", false, "api.mcp.disabled", "api.mcp.disable_denied", "disable the MCP server", "MCP server disabled.")).anyState = true
	s.on("GET /version", "read", func(*Ctx) (int, any) { return 200, Text(app.Version) })
	s.on("POST /feedback", "", feedback).noAuth = true
	s.on("GET /deploy", "deploy", post)
}

func instanceSwitch(column string, value bool, event, deniedEvent, what, done string) Handler {
	return func(c *Ctx) (int, any) {
		if c.Team != 0 || !c.Actor.InstanceAdmin() {
			c.Audit(deniedEvent, map[string]any{"team_id": c.Team}, "warning")
			return 403, msg("You are not allowed to " + what + ".")
		}
		c.UpdateSettings(map[string]any{column: value})
		c.Audit(event, map[string]any{"team_id": c.Team})
		return 200, msg(done)
	}
}

func feedback(c *Ctx) (int, any) {
	if n, _ := c.Limits.Hit("feedback:"+ClientIP(c.R), time.Minute); n > 3 {
		return 429, msg("Too Many Attempts.")
	}
	if errs := valid.Check(c.In, valid.Rules{"content": {"required", "string", "min:10", "max:2000"}}); errs != nil {
		return 422, map[string]any{"message": errs["content"][0], "errors": errs}
	}
	if url := os.Getenv("FEEDBACK_DISCORD_WEBHOOK"); url != "" {
		raw, _ := json.Marshal(map[string]any{"content": c.In["content"], "allowed_mentions": map[string]any{"parse": []string{}}})
		client := http.Client{Timeout: 5 * time.Second}
		res, err := client.Post(url, "application/json", bytes.NewReader(raw))
		if err == nil {
			res.Body.Close()
		}
		if err != nil || res.StatusCode >= 300 {
			return 502, msg("Feedback could not be delivered.")
		}
	}
	return 200, msg("Feedback sent.")
}
