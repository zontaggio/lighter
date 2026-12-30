package api

import (
	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/server"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
	"slices"
	"strings"
)

var destinationTables = []string{"standalone_dockers", "swarm_dockers"}

func (s *Server) destinationRoutes() {
	s.UI("POST /server/{uuid}/network", Ready, func(c *Ctx) (int, any) { return saveDestination(c, true) })
	s.on("GET /destinations", "read", listDestinations)
	s.on("GET /servers/{uuid}/destinations", "read", listDestinations)
	s.on("POST /servers/{uuid}/destinations", "write", createDestination)
	s.on("GET /destinations/{uuid}", "read", destination)
	s.on("PATCH /destinations/{uuid}", "write", destination)
	s.on("DELETE /destinations/{uuid}", "delete", destination)
}
func showDestination(d, s *store.Row) any {
	v := pick([]*store.Row{d}, "uuid", "name", "network", "created_at", "updated_at")[0].ToMap()
	v["server_uuid"] = s.UUID()
	v["type"] = strings.TrimSuffix(d.T.Name, "_dockers")
	return v
}
func listDestinations(c *Ctx) (int, any) {
	hosts := c.DB.All("servers", "team_id=?", c.Team)
	if c.Param("uuid") != "" {
		hosts = []*store.Row{c.Server(c.Param("uuid"))}
	}
	out := []any{}
	for _, table := range destinationTables {
		for _, host := range hosts {
			for _, d := range c.DB.All(table, "server_id=?", host.ID()) {
				out = append(out, showDestination(d, host))
			}
		}
	}
	return 200, out
}
func createDestination(c *Ctx) (int, any) { return saveDestination(c, false) }
func saveDestination(c *Ctx, existing bool) (int, any) {
	s := managedServer(c)
	c.NeedJSON()
	c.Check([]string{"network", "name", "type"}, valid.Rules{"name": {"nullable", "string", "max:255"}, "network": {"required", "string", "max:255", valid.NetworkPattern}, "type": {"nullable", "in:standalone,swarm"}}, valid.Messages{"network.required": "This field is required."})
	n := c.Str("network")
	if slices.Contains([]string{"bridge", "host", "none"}, strings.ToLower(n)) {
		panic(app.Invalid("network", "The network name is reserved by Docker. Use a different name."))
	}
	st := app.SettingsOf(c.DB, s)
	kind := "standalone"
	if st.Bool("is_swarm_manager") || st.Bool("is_swarm_worker") {
		kind = "swarm"
	}
	if c.Has("type") && c.Str("type") != kind {
		c.Fail(422, "Destination type must be "+kind+" for this server.")
	}
	table := kind + "_dockers"
	c.AuthorizeCreate(table, s)
	if c.DB.Exists(table, "server_id=? AND network=?", s.ID(), n) {
		c.Fail(409, "A destination with this network already exists on the server.")
	}
	if kind == "standalone" || existing {
		if !app.Functional(c.DB, s) {
			c.Fail(400, "Server is not functional.")
		}
		out, e := remote.Run(c.R.Context(), c.Remote, s, "docker network ls --format '{{.Name}}'")
		if e != nil {
			c.Fail(400, "Could not read the Docker networks on the server. Check that the server is reachable and try again.")
		}
		found := slices.Contains(strings.Fields(out), n)
		if existing && !found {
			c.Fail(422, "The network is no longer on this server.")
		}
		if !existing && found {
			panic(app.Invalid("network", "A Docker network with this name already exists on the server. Use a new network name."))
		}
	}
	name := c.Str("name")
	if name == "" {
		name = s.Str("name") + "-" + n
	}
	var d *store.Row
	// Another request can create this network during the remote check.
	if err := c.DB.Tx(func(db *store.DB) error {
		if db.Exists(table, "server_id=? AND network=?", s.ID(), n) {
			return app.Fail(409, "A destination with this network already exists on the server.")
		}
		d = db.Create(table, map[string]any{"server_id": s.ID(), "network": n, "name": name})
		return nil
	}); err != nil {
		panic(err)
	}
	if kind == "standalone" {
		server.ConnectNetwork(c.R.Context(), c.App, s, n)
	}
	return 201, showDestination(d, s)
}
func destination(c *Ctx) (int, any) {
	if c.R.Method == "PATCH" {
		c.NeedJSON()
		c.Check([]string{"name"}, valid.Rules{"name": {"required", "string", "max:255"}}, valid.Messages{"name.required": "This field is required."})
	}
	for _, table := range destinationTables {
		d := c.DB.One(table, "uuid=? AND server_id IN (SELECT id FROM servers WHERE team_id=? AND deleted_at IS NULL)", c.Param("uuid"), c.Team)
		if d == nil {
			continue
		}
		switch c.R.Method {
		case "PATCH":
			c.Authorize("update", d)
			c.DB.Update(d, c.Only("name"))
		case "DELETE":
			c.Authorize("delete", d)
			for _, t := range access.ResourceTables {
				if c.DB.Exists(t, "destination_id=? AND destination_type=?", d.ID(), app.Class(table)) {
					c.Fail(409, "Destination has attached resources, detach first.")
				}
			}
			if table == "standalone_dockers" && c.DB.Exists("additional_destinations", "standalone_docker_id=?", d.ID()) {
				c.Fail(409, "Destination has attached resources, detach first.")
			}
			if table == "standalone_dockers" {
				host := c.DB.Find("servers", d.Int("server_id"))
				if server.Transferred(host) {
					c.Fail(422, "This server was transferred to another Jangada instance.")
				}
				network := remote.Quote(d.Str("network"))
				remote.Try(c.R.Context(), c.Remote, host, "docker network disconnect "+network+" coolify-proxy")
				remove := "if errors=$(docker network rm " + network + " 2>&1); then exit 0; fi; test -n \"$errors\" && ! printf '%s\\n' \"$errors\" | grep -Ev 'network .* not found' | grep -q ."
				if _, err := remote.Run(c.R.Context(), c.Remote, host, remove); err != nil {
					c.Fail(400, "Could not remove the Docker network.")
				}
			}
			c.DB.Delete(d)
			return 200, msg("Deleted.")
		}
		return 200, showDestination(d, c.DB.Find("servers", d.Int("server_id")))
	}
	return 404, msg(`No query results for model [App\Models\SwarmDocker].`)
}
