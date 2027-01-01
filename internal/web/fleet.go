package web

import (
	"cmp"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/account"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
)

// fleet is the list of the security page of a team, or of one server: what each resource needs, or with a search the
// resources with a vulnerability or package. It comes from the address of the page, so that an export has the same rows.
type fleet struct {
	server                      *store.Row // of the page of one server
	search                      string
	status, servers, projects   []string // chosen
	all                         bool     // also resources that were not scanned
	rows                        []fleetRow
	resources                   int
	counts                      map[string]int // by status, of the chosen servers and projects
	serverOptions, projectNames map[string]string
	missing                     int // resources that were not scanned
	missingOn                   map[int64]bool
}

type fleetRow struct {
	api.Scanned
	match body // the finding to act on first
	more  int
}

var matchStates = []string{"fixed", "no_fix", "ignored"}
var stateLabels = map[string]string{"fixed": "Fix available upstream", "no_fix": "No fix yet", "ignored": "Ignored"}

func fleetOf(c *api.Ctx, on *store.Row) *fleet {
	q := c.R.URL.Query()
	list := func(key string) []string { return strings.Split(q.Get(key), ",") }
	f := &fleet{server: on, search: strings.TrimSpace(q.Get("search")), all: q.Get("all") == "true", counts: map[string]int{}, serverOptions: map[string]string{}, projectNames: map[string]string{}, missingOn: map[int64]bool{}}
	term := searchTerm(f.search)
	var rows []fleetRow
	api.Fleet(c, func(x api.Scanned) {
		if on != nil && (x.Server == nil || x.Server.ID() != on.ID()) {
			return
		}
		f.resources++
		if x.Server != nil {
			f.serverOptions[x.Server.UUID()] = x.Server.Str("name")
		}
		f.projectNames[x.Project.UUID()] = x.Project.Str("name")
		row := fleetRow{Scanned: x}
		if term != "" {
			row.find(term)
		}
		row.Findings = nil
		rows = append(rows, row)
	})
	known := func(values []string, ok func(string) bool) []string {
		return slices.DeleteFunc(values, func(v string) bool { return !ok(v) })
	}
	f.status = known(list("status"), func(v string) bool { return slices.Contains(imagescan.Statuses, v) })
	f.servers = known(list("server"), func(v string) bool { return f.serverOptions[v] != "" })
	f.projects = known(list("project"), func(v string) bool { return f.projectNames[v] != "" })
	for _, x := range rows {
		if len(f.servers) > 0 && (x.Server == nil || !slices.Contains(f.servers, x.Server.UUID())) || len(f.projects) > 0 && !slices.Contains(f.projects, x.Project.UUID()) {
			continue
		}
		status := store.String(x.Security["status"])
		f.counts[status]++
		if status == "not_checked" {
			f.missing++
			if x.Server != nil {
				f.missingOn[x.Server.ID()] = true
			}
		}
		shown := slices.Contains(f.status, status) || len(f.status) == 0 && (f.all || status != "not_checked")
		if shown && (f.search == "" || x.match != nil) {
			f.rows = append(f.rows, x)
		}
	}
	slices.SortStableFunc(f.rows, func(a, b fleetRow) int {
		if f.search != "" {
			return cmp.Or(byMatch(a.match, b.match), natural(a.Row.Str("name"), b.Row.Str("name")))
		}
		return cmp.Or(a.Urgency()-b.Urgency(), natural(a.Row.Str("name"), b.Row.Str("name")))
	})
	return f
}

func searchTerm(text string) string {
	term := []rune(strings.ToLower(strings.TrimSpace(strings.NewReplacer(`"`, "", `\`, "").Replace(text))))
	return string(term[:min(100, len(term))])
}

// find keeps the finding with this ID, alias, or package that a user can do the most about.
func (x *fleetRow) find(term string) {
	for _, v := range x.Findings {
		names := []any{v["id"], v["package"]}
		if aliases, ok := v["aliases"].([]any); ok {
			names = append(names, aliases...)
		}
		if !slices.ContainsFunc(names, func(name any) bool { return strings.Contains(strings.ToLower(store.String(name)), term) }) {
			continue
		}
		if x.match == nil {
			x.match = v
			continue
		}
		x.more++
		if cmp.Or(byMatch(v, x.match), strings.Compare(store.String(v["id"]), store.String(x.match["id"]))) < 0 {
			x.match = v
		}
	}
}

func byMatch(a, b body) int {
	place := func(list []string, v any) int { return slices.Index(list, store.String(v)) }
	return cmp.Or(place(matchStates, a["state"])-place(matchStates, b["state"]), place(imagescan.Severities, a["severity"])-place(imagescan.Severities, b["severity"]))
}

var digits = regexp.MustCompile(`\d+|\D+`)

// natural compares names like people do: app-2 is before App-10.
func natural(a, b string) int {
	x, y := digits.FindAllString(strings.ToLower(a), -1), digits.FindAllString(strings.ToLower(b), -1)
	for i := range min(len(x), len(y)) {
		n, err := strconv.Atoi(x[i])
		m, err2 := strconv.Atoi(y[i])
		order := strings.Compare(x[i], y[i])
		if err == nil && err2 == nil {
			order = cmp.Compare(n, m)
		}
		if order != 0 {
			return order
		}
	}
	return len(x) - len(y)
}

func (x *fleetRow) url() string {
	return fmt.Sprintf("/project/%s/environment/%s/%s/%s/vulnerabilities", x.Project.UUID(), x.Environment.UUID(), x.Kind, x.Row.UUID())
}

// images is "2 of 3 images" for an update of a resource with several images.
func (x *fleetRow) images() string {
	if !strings.HasPrefix(store.String(x.Security["status"]), "update_") || x.Updates < 1 || x.Total < 2 {
		return ""
	}
	return fmt.Sprintf("%d of %d images", x.Updates, x.Total)
}

func (x *fleetRow) serverName() string {
	if x.Server == nil {
		return ""
	}
	return x.Server.Str("name")
}

func notScanned(resources, servers int) string {
	text := plural(int64(resources), "resource")
	if servers > 0 {
		text += " on " + plural(int64(servers), "server")
	}
	if resources == 1 {
		return text + " was not scanned, so Lighter cannot tell."
	}
	return text + " were not scanned, so Lighter cannot tell."
}

func (f *fleet) parts(c *api.Ctx) []any {
	filter := func(name, label string, chosen []string, options map[string]string) any {
		field := Field{Name: name, Label: label, Type: "list", Placeholder: "All", Value: chosen}
		for value, text := range options {
			field.Options = append(field.Options, Option{Value: value, Label: text})
		}
		slices.SortFunc(field.Options, func(a, b Option) int { return cmp.Or(natural(a.Label, b.Label), strings.Compare(a.Value, b.Value)) })
		return field
	}
	status := Field{Name: "status", Label: "Status", Type: "list", Placeholder: "All", Value: f.status}
	for _, v := range imagescan.Statuses {
		status.Options = append(status.Options, Option{Value: v, Label: fmt.Sprintf("%s (%d)", imagescan.Labels[v], f.counts[v])})
	}
	query := Query{Fields: []any{Field{Name: "search", Label: "Search", Placeholder: "Search by CVE, GHSA, or package", Value: f.search}, status}}
	if f.server == nil && len(f.serverOptions) > 0 {
		query.Fields = append(query.Fields, filter("server", "Server", f.servers, f.serverOptions))
	}
	if len(f.projectNames) > 0 {
		query.Fields = append(query.Fields, filter("project", "Project", f.projects, f.projectNames))
	}
	if f.all {
		query.Fields = append(query.Fields, Field{Name: "all", Type: "hidden", Value: "true"})
	}
	out := []any{query}
	if len(f.status)+len(f.servers)+len(f.projects) > 0 {
		out = append(out, Button{Label: "Reset filters", URL: c.R.URL.Path})
	}
	table := Table{Head: []string{"Resource", "Project / Environment", "Status", "Action", "Server", "Checked"}}
	switch {
	case f.search != "":
		table.Head[2], table.Head[3] = "Match", "State"
		table.Empty = "No scanned image has this vulnerability or package. Check the ID, or search for the package name."
	case len(f.status)+len(f.servers)+len(f.projects) > 0:
		table.Empty = "No matching resources. Try other filters, or reset them."
	case f.resources == 0:
		table.Empty = "No resources yet. The resources of your team show here."
	default:
		table.Empty = "No resource was scanned yet. Resources that were not scanned are hidden. Lighter scans an image when it deploys or starts it on a server that scans images."
	}
	for _, x := range f.rows {
		name := Link{Label: x.Row.Str("name"), URL: x.url()}
		badge := securityBadge(x.Security)
		row := []any{name, x.Project.Str("name") + " / " + x.Environment.Str("name")}
		if f.search != "" {
			match := fmt.Sprintf("%s · %s %s", x.match["id"], x.match["package"], x.match["version"])
			if x.more > 0 {
				match += fmt.Sprintf(" +%d more", x.more)
			}
			row[0] = []any{name, badge}
			row = append(row, []any{Badge{app.Headline(store.String(x.match["severity"])), ""}, Text(match)}, x.state())
		} else {
			state := []any{badge}
			if images := x.images(); images != "" {
				state = append(state, Text(images))
			}
			var action any = store.String(x.Security["action"])
			if s := x.Security["status"]; s != "no_fix" && s != "not_checked" && s != "ok" {
				action = Link{Label: store.String(action), URL: x.url()}
			}
			row = append(row, state, action)
		}
		table.Rows = append(table.Rows, Row{Cells: append(row, x.serverName(), store.String(x.Security["checked_at"]))})
	}
	out = append(out, table)
	if f.missing > 0 {
		out = append(out, Text(notScanned(f.missing, len(f.missingOn))))
		if f.search == "" && len(f.status) == 0 {
			q := c.R.URL.Query()
			toggle := Button{Label: "Show them", Kind: "link"}
			if q.Set("all", "true"); f.all {
				toggle.Label = "Hide them"
				q.Del("all")
			}
			toggle.URL = c.R.URL.Path + "?" + q.Encode()
			out = append(out, toggle)
		}
	}
	if len(f.rows) > 0 {
		out = append(out, exportMenu(c, c.R.URL.Path, len(f.rows), "resource"))
	}
	return out
}

// state tells what can be done about the match.
func (x *fleetRow) state() string {
	text := stateLabels[store.String(x.match["state"])]
	if fixed := store.String(x.match["fixed_in"]); fixed != "" && x.match["state"] == "fixed" {
		text += " → " + fixed
	}
	return text
}

func (f *fleet) export(c *api.Ctx) imagescan.Export {
	entries := []body{}
	for _, x := range f.rows {
		entry := body{"resource": x.Row.Str("name"), "type": x.Kind, "project": x.Project.Str("name"), "environment": x.Environment.Str("name"), "server": nil,
			"status": x.Security["label"], "checked_at": x.Security["checked_at"], "url": account.BaseURL(c.App) + x.url()}
		if x.Server != nil {
			entry["server"] = x.serverName()
		}
		if f.search != "" {
			for key, v := range map[string]any{"match_id": x.match["id"], "severity": app.Headline(store.String(x.match["severity"])), "package": x.match["package"], "version": x.match["version"], "state": stateLabels[store.String(x.match["state"])], "fixed_in": x.match["fixed_in"], "other_matches": x.more} {
				entry[key] = v
			}
		} else {
			entry["action"], entry["images"] = x.Security["action"], nil
			if images := x.images(); images != "" {
				entry["images"] = images
			}
		}
		entries = append(entries, entry)
	}
	team := c.DB.Find("teams", c.Team).Str("name")
	of, meta := team, body{"team": team, "search": nil}
	if f.server != nil {
		of = f.server.Str("name")
	}
	title := "Security of " + of
	if f.search != "" {
		title, meta["search"] = "Resources with "+f.search, f.search
	}
	e := imagescan.ExportFleet(title+" ("+plural(int64(len(entries)), "resource")+")", meta, entries)
	e.File = fileName(of, "security")
	return e
}

// ---- notices

// dismissed reads what a user closed; the cookie holds what the notice was about.
func dismissed(c *api.Ctx, key string) string {
	cookie, err := c.R.Cookie("dismiss-" + key + "-" + strconv.FormatInt(c.Team, 10))
	if err != nil {
		return ""
	}
	return cookie.Value
}

func dismiss(c *api.Ctx, key, value string) {
	age := 31536000
	if value == "" {
		age = -1
	}
	http.SetCookie(c.W, &http.Cookie{Name: "dismiss-" + key + "-" + strconv.FormatInt(c.Team, 10), Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}

func notice(key, title string, link Link) []any {
	return []any{Section{Title: title, Body: []any{link, Button{Label: "Dismiss", Name: "Dismiss " + title, Action: "POST /ui/reminders/" + key}}}}
}

// notScanningServers counts the servers of the team that do not scan images. A transferred server is only an archive.
func notScanningServers(c *api.Ctx) (n int) {
	for _, r := range c.DB.All("servers", "team_id = ?", c.Team) {
		if !server.Transferred(r) && !app.SettingsOf(c.DB, r).Bool("is_image_scan_enabled") {
			n++
		}
	}
	return n
}

func serversNotScanning(c *api.Ctx) []any {
	if !c.Actor.Admin(c.Team) {
		return nil
	}
	n := notScanningServers(c)
	if n == 0 || dismissed(c, "scanning") == strconv.Itoa(n) {
		return nil
	}
	title := "1 server does not scan images."
	if n > 1 {
		title = fmt.Sprintf("%d servers do not scan images.", n)
	}
	return notice("scanning", title, Link{Label: "Go to servers", URL: "/servers"})
}

// updateNow returns a short name of each resource that needs a security update now.
func updateNow(c *api.Ctx) (names []string) {
	for _, r := range api.Resources(c) {
		if marker := imagescan.Marker(c.DB, c.Team, r); marker["status"] == "update_now" {
			names = append(names, r.UUID()[:min(8, len(r.UUID()))])
		}
	}
	return names
}

// updateNotice stays away after "Dismiss" until another resource needs an update now.
func updateNotice(c *api.Ctx) []any {
	names, old := updateNow(c), dismissed(c, "security")
	if len(names) == 0 && old != "" {
		dismiss(c, "security", "")
	}
	if !slices.ContainsFunc(names, func(name string) bool { return !strings.Contains(old, name) }) {
		return nil
	}
	title := "1 resource needs a security update now."
	if n := len(names); n > 1 {
		title = fmt.Sprintf("%d resources need a security update now.", n)
	}
	return notice("security", title, Link{Label: "Review", URL: "/vulnerabilities?status=update_now"})
}

// marked adds the badge of a resource in a list to its status.
func marked(c *api.Ctx, r *store.Row, status Badge, url string) any {
	marker := imagescan.Marker(c.DB, c.Team, r)
	if marker == nil {
		return status
	}
	return []any{status, Button{Label: store.String(marker["text"]), Name: store.String(marker["label"]), Title: store.String(marker["tooltip"]), Kind: "link", URL: url + "/vulnerabilities"}}
}
