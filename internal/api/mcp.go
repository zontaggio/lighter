package api

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/store"
)

// Coolify 4.7.13 public tool descriptions and schemas, prompt templates, recipes
// and fixed RestActionTool routes from CoolifyServer::TOOLS. No user or instance data.
//
//go:embed mcp_catalog.json
var mcpCatalog []byte

type mcpAction struct {
	Name, Method, Path, Ability, Description string
	Paths                                    map[string]string
	Resources                                []string
	Confirm                                  bool
}
type mcpTool struct {
	Name    string
	Team    bool
	Schema  card
	Actions []mcpAction
	Params  []string
}

var mcp struct {
	Sensitive []string
	Methods   map[string]card
	Tools     []mcpTool
	Recipes   []card
	Workflow  []string
}

func init() {
	if err := json.Unmarshal(mcpCatalog, &mcp); err != nil {
		panic(err)
	}
}
func object(x any) card { v, _ := x.(card); return v }

func (c *Ctx) mcpCan(ability string) bool {
	return can(c.Actor.Token, "root") || can(c.Actor.Token, ability)
}
func (t *mcpTool) visible(c *Ctx) bool {
	if t.Team && !c.Actor.WholeTeam(c.Team) {
		return false
	}
	switch t.Name {
	case "deploy", "cancel_deployment", "control":
		return c.mcpCan("deploy")
	case "get_logs":
		return c.mcpCan("read:sensitive")
	case "list_github_repositories", "list_github_branches":
		return c.DB.Exists("github_apps", "1")
	}
	return len(t.Actions) == 0 || slices.ContainsFunc(t.Actions, func(a mcpAction) bool { return c.mcpCan(a.Ability) })
}
func (t *mcpTool) schema(c *Ctx) card {
	if len(t.Actions) == 0 {
		return t.Schema
	}
	out := maps.Clone(t.Schema)
	sc := maps.Clone(object(out["inputSchema"]))
	props := maps.Clone(object(sc["properties"]))
	var names, lines, resources []string
	for _, a := range t.Actions {
		if !c.mcpCan(a.Ability) {
			continue
		}
		line := a.Name + ": " + a.Description
		if a.Confirm {
			line += " (needs confirm=true)"
			props["confirm"] = card{"type": "boolean", "description": "Must be true for destructive actions."}
		}
		names = append(names, a.Name)
		lines = append(lines, line)
		for _, r := range a.Resources {
			if !slices.Contains(resources, r) {
				resources = append(resources, r)
			}
		}
	}
	props["action"] = card{"type": "string", "enum": names, "description": strings.Join(lines, "; ")}
	if len(resources) > 0 {
		props["resource"] = card{"type": "string", "enum": resources, "description": "Resource type for actions that support several (" + strings.Join(resources, " | ") + ")."}
	}
	sc["properties"] = props
	out["inputSchema"] = sc
	return out
}

func mcpRequest(c *Ctx) (int, any) {
	if allow := strings.TrimSpace(c.Settings().Str("allowed_ips")); allow != "" && allow != "0.0.0.0" && !InList(c.API.ClientIP(c.R), allow) {
		return 403, card{"success": false, "message": "You are not allowed to access the API."}
	}
	if !c.DB.Find("teams", c.Team).Bool("is_mcp_server_enabled") {
		return 403, msg("MCP server is disabled for this team.")
	}
	reply := card{"jsonrpc": "2.0", "id": c.In["id"]}
	fail := func(code int, message string) (int, any) {
		reply["error"] = card{"code": code, "message": message}
		status := 400
		if code == -32601 {
			status = 404
		} else if code == -32603 {
			status = 500
		}
		return status, reply
	}
	if !json.Valid(c.body) {
		return fail(-32700, "Parse error")
	}
	method := c.Str("method")
	params := object(c.In["params"])
	name, _ := params["name"].(string)
	args := object(params["arguments"])
	if !c.Has("id") && strings.HasPrefix(method, "notifications/") {
		return 202, Text("")
	}
	if c.Str("jsonrpc") != "2.0" || method == "" {
		return fail(-32600, "Invalid Request")
	}
	result := card{}
	switch method {
	case "ping":
	case "initialize", "prompts/list", "resources/list", "resources/templates/list":
		result = maps.Clone(mcp.Methods[method])
		if method == "initialize" && (params["protocolVersion"] == "2025-03-26" || params["protocolVersion"] == "2025-06-18") {
			result["protocolVersion"] = params["protocolVersion"]
		}
	case "prompts/get":
		if name == "" {
			return fail(-32602, "Missing [name] parameter.")
		}
		if name != "troubleshoot_application" && name != "explain_failed_deploy" {
			return fail(-32602, "Prompt ["+name+"] not found.")
		}
		key, value := name, ""
		for _, k := range []string{"deployment_uuid", "application_uuid", "uuid"} {
			if v, ok := args[k].(string); ok && mcp.Methods[name+k] != nil {
				key = name + k
				value = v
				break
			}
		}
		raw, _ := json.Marshal(mcp.Methods[key])
		escaped, _ := json.Marshal(value)
		json.Unmarshal(bytes.ReplaceAll(raw, []byte("MCPARG"), escaped[1:len(escaped)-1]), &result)
	case "resources/read":
		uri, _ := params["uri"].(string)
		tool := "get_infrastructure_overview"
		a := card{}
		if uuid, ok := strings.CutPrefix(uri, "coolify://application/"); ok {
			tool = "get_application"
			a["uuid"] = uuid
		} else if uri != "coolify://overview" {
			status, _ := fail(-32602, "Resource ["+uri+"] not found.")
			object(reply["error"])["data"] = card{"uri": uri}
			return status, reply
		}
		if !c.mcpCan("read") {
			return fail(-32603, "Missing required permissions: read")
		}
		payload, err := c.mcpRead(tool, a)
		if err != "" {
			return fail(-32603, err)
		}
		result["contents"] = []card{{"uri": uri, "mimeType": "application/json", "text": string(store.AppendJSON(nil, payload.Data))}}
	case "tools/list":
		list := []card{}
		for _, t := range mcp.Tools {
			if t.visible(c) {
				list = append(list, t.schema(c))
			}
		}
		result["tools"] = list
	case "tools/call":
		if name == "" {
			return fail(-32602, "Missing [name] parameter.")
		}
		i := slices.IndexFunc(mcp.Tools, func(t mcpTool) bool { return t.Name == name })
		if i < 0 || !mcp.Tools[i].visible(c) {
			return fail(-32602, "Tool ["+name+"] not found.")
		}
		t := mcp.Tools[i]
		var payload mcpResponse
		var err string
		if len(t.Actions) > 0 {
			payload.Data, err = t.call(c, args)
		} else if !c.mcpCan("read") && !slices.Contains([]string{"deploy", "cancel_deployment", "control", "get_logs"}, name) {
			err = "Missing required permissions: read"
		} else {
			payload, err = c.mcpRead(name, args)
		}
		text, outcome := err, "error"
		if err == "" {
			payload.Actions = slices.DeleteFunc(payload.Actions, func(a suggestion) bool {
				switch a.Tool {
				case "control", "deploy", "cancel_deployment":
					return !c.mcpCan("deploy")
				case "get_logs":
					return !c.mcpCan("read:sensitive")
				}
				return false
			})
			raw, marshalErr := mcpJSON(payload)
			if marshalErr != nil {
				return fail(-32603, "Could not serialize tool result.")
			}
			text = string(raw)
			outcome = "success"
		} else if strings.HasPrefix(err, "Missing required permissions:") {
			outcome = "denied"
		}
		audit := card{"team_id": c.Team, "tool": name, "outcome": outcome}
		if uuid, ok := args["uuid"].(string); ok && segment.MatchString(uuid) {
			audit["resource_uuid"] = uuid
		}
		c.Audit("mcp.tool.called", audit)
		result = card{"isError": err != "", "content": []card{{"type": "text", "text": text}}}
	default:
		return fail(-32601, "The method ["+method+"] was not found.")
	}
	reply["result"] = result
	return 200, reply
}

type mcpResponse struct {
	Data       any          `json:"data"`
	Actions    []suggestion `json:"_actions,omitempty"`
	Pagination any          `json:"_pagination,omitempty"`
}

func (t *mcpTool) call(c *Ctx, args card) (any, string) {
	// The 4.7.13 image omits this action from the published tool list.
	actions := t.Actions
	if t.Name == "manage_server" && args["action"] == "restore_previous_ip" {
		actions = []mcpAction{{Name: "restore_previous_ip", Ability: "write", Method: "POST", Path: "servers/{uuid}/previous-ip/restore"}}
	}
	var names []string
	for _, a := range actions {
		if c.mcpCan(a.Ability) {
			names = append(names, a.Name)
		}
		if args["action"] != a.Name {
			continue
		}
		if !c.mcpCan(a.Ability) {
			return nil, "Missing required permissions: " + a.Ability
		}
		if a.Confirm && !mcpConfirmed(args) {
			return nil, t.Name + " " + a.Name + " requires confirm=true."
		}
		path := a.Path
		if a.Paths != nil {
			key, _ := args["resource"].(string)
			path = a.Paths[key]
			if path == "" {
				return nil, "resource must be one of: " + strings.Join(a.Resources, ", ") + "."
			}
		}
		data := object(args["data"])
		if data == nil && args["data"] != nil {
			if l, ok := args["data"].([]any); !ok || len(l) > 0 {
				return nil, "data must be a JSON object."
			}
		}
		for _, k := range t.Params {
			switch args[k].(type) {
			case card, []any:
				return nil, k + " must be a string."
			}
		}
		return c.mcpREST(a.Method, path, args, data, true)
	}
	return nil, "action must be one of: " + strings.Join(names, ", ") + "."
}
func mcpConfirmed(args card) bool {
	switch v := args["confirm"].(type) {
	case string:
		return store.ToBool(strings.ToLower(v))
	case bool:
		return v
	case int64:
		return v == 1
	}
	return false
}

var segment = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,254}$`)
var placeholder = regexp.MustCompile(`\{\w+\}`)
var mcpNever = regexp.MustCompile(`(?i)(private_key|secret|api_key|license_key|user_key|webhook_url|password|^(internal|external)_db_url$|(^|_)token$)`)

func mcpScrub(v any, management, sensitive bool) {
	switch x := v.(type) {
	case card:
		for k, val := range x {
			if mcpNever.MatchString(k) || (!management || !sensitive) && !(management && k == "id") && slices.Contains(mcp.Sensitive, k) || x["is_shown_once"] == true && (k == "value" || k == "real_value") {
				delete(x, k)
				continue
			}
			mcpScrub(val, management, sensitive)
		}
	case []any:
		for _, e := range x {
			mcpScrub(e, management, sensitive)
		}
	}
}

// mcpREST dispatches only fixed route templates. It reuses API permissions and
// decoding without making an HTTP request or charging the rate limit twice.
func (c *Ctx) mcpREST(method, path string, args, data card, management bool) (any, string) {
	invalid := ""
	path = placeholder.ReplaceAllStringFunc(path, func(token string) string {
		k := token[1 : len(token)-1]
		v := store.String(args[k])
		if !segment.MatchString(v) || strings.Contains(v, "..") {
			if invalid == "" {
				invalid = k
			}
			return ""
		}
		return v
	})
	if invalid != "" {
		return nil, invalid + " is missing or has invalid characters."
	}
	for _, p := range []string{"enable", "disable", "mcp/", "feedback", "sentinel/", "settings/", "teams"} {
		if strings.HasPrefix(path, p) {
			return nil, "This API route is not available through MCP."
		}
	}
	rt, params, _ := c.API.routes.find(method, "/"+path)
	if rt == nil || rt.noAuth || rt.ui {
		return nil, "Not found."
	}
	if data == nil {
		data = card{}
	}
	raw := store.AppendJSON(nil, data)
	if len(raw) > 1<<20 {
		return nil, "Request data is too large."
	}
	uri := "/api/v1/" + path
	if method == "GET" || method == "DELETE" {
		q := url.Values{}
		for k, v := range data {
			if v != nil {
				q.Set(k, store.String(v))
			}
		}
		uri += "?" + q.Encode()
		raw = nil
	}
	sub := *c
	sub.mcpOrigin = true
	sub.params = params
	sub.In = card{}
	sub.body = nil
	sub.isJSON = false
	sub.W = httptest.NewRecorder()
	sub.R = c.R.Clone(c.R.Context())
	sub.R.Method = method
	sub.R.URL, _ = url.Parse(uri)
	sub.R.RequestURI = uri
	sub.R.Body = io.NopCloser(bytes.NewReader(raw))
	sub.R.ContentLength = int64(len(raw))
	sub.R.Header.Set("Content-Type", "application/json")
	status, value := func() (status int, value any) {
		defer func() {
			if e := recover(); e != nil {
				status, value = problem(e)
			}
		}()
		sub.read()
		if status, value = c.API.authorize(&sub, rt); status != 0 {
			return
		}
		return rt.run(&sub)
	}()
	var decoded any
	if json.Unmarshal(store.AppendJSON(nil, value), &decoded) != nil {
		return nil, "Request failed."
	}
	// Only the dedicated log tool can read this field, after both the tool
	// and the resource have passed sensitive-access checks.
	if status == 200 && !management && method == "GET" && strings.HasSuffix(path, "/logs") && c.mcpCan("read:sensitive") {
		if object(decoded)["choices"] != nil {
			return decoded, ""
		}
		return store.String(object(decoded)["logs"]), ""
	}
	// Restore only configuration fields expressly exposed by each detail
	// tool, after the underlying handler has applied resource-level access.
	var config card
	if status == 200 && method == "GET" && !management && sub.Sensitive && strings.Count(path, "/") == 1 {
		config = card{}
		group, _, _ := strings.Cut(path, "/")
		fields := map[string]string{
			"applications": "install_command build_command start_command pre_deployment_command post_deployment_command health_check_command health_check_response_text custom_docker_run_options docker_compose_custom_start_command docker_compose_custom_build_command custom_nginx_configuration",
			"services":     "docker_compose_raw docker_compose",
			"databases":    "mysql_conf postgres_conf redis_conf mongo_conf mariadb_conf keydb_conf custom_docker_run_options",
		}
		for _, key := range strings.Fields(fields[group]) {
			if v, ok := object(decoded)[key]; ok {
				config[key] = v
			}
		}
	}
	mcpScrub(decoded, management, sub.Sensitive)
	if config != nil {
		maps.Copy(object(decoded), config)
	}
	if status >= 400 {
		body := object(decoded)
		message, _ := body["message"].(string)
		if message == "" {
			message = "Request failed."
		}
		if v := body["errors"]; v != nil {
			message += fmt.Sprintf(" %s", store.AppendJSON(nil, v))
		}
		if v := body["conflict"]; v != nil {
			message += " " + string(store.AppendJSON(nil, card{"conflict": v}))
		}
		return nil, message
	}
	return decoded, ""
}
