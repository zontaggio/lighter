package web

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/deploy"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
)

func (s *Server) scanActions(path string) {
	s.api.UI("POST "+path+"/scan", api.Ready, scanNow)
	s.api.UI("POST "+path+"/update", api.Ready, updateImage)
	s.api.UI("POST "+path+"/rebuild", api.Ready, rebuildImage)
	s.api.UI("DELETE "+path+"/override/{service}", api.Ready, removeOverride)
	s.api.UI("POST "+path+"/scanner", api.Ready, changeScanner)
	s.api.UI("DELETE "+path+"/scanner", api.Ready, changeScanner)
}

// must ends the request when a step was refused.
func must(err error) {
	if err != nil {
		panic(err)
	}
}

func scanAudit(c *api.Ctx, event string, r *store.Row, more body) {
	m := body{"team_id": c.Team, "resource_type": app.Class(r.T.Name), "resource_uuid": r.UUID()}
	for k, v := range more {
		m[k] = v
	}
	c.Audit("ui.image_scan."+event, m)
}

// scanned returns the application, database or service of the address.
func scanned(c *api.Ctx) *store.Row {
	r := scanScope(c)
	if r == nil || r.T.Name == "teams" || r.T.Name == "servers" {
		c.Fail(404, "Unknown scope.")
	}
	return r
}

func scanNow(c *api.Ctx) (int, any) {
	r := scanScope(c)
	if r != nil && r.T.Name == "servers" {
		must(imagescan.ScanHostNow(c.App, r))
		return 200, body{}
	}
	r = scanned(c)
	must(imagescan.ScanNow(c.App, r))
	scanAudit(c, "scan_now", r, nil)
	return 200, body{}
}

func updateImage(c *api.Ctx) (int, any) {
	r := scanned(c)
	c.Authorize("deploy", r)
	if r.ID() == 0 && r.T.Name != "applications" {
		c.Fail(403, "Update Lighter to get newer versions of its own images.")
	}
	var x *imagescan.Action
	for _, one := range imagescan.Load(c.DB, c.Team, r).Actions {
		if one.Key() == c.Str("key") && len(one.Parts) > 0 {
			x = one
		}
	}
	if x == nil {
		c.Fail(409, "This update is no longer offered. Reload the page.")
	}
	must(database.StartBlocked(c.R.Context(), c.App, r))
	must(imagescan.Update(c.App, r, x, func(d *store.DB) error {
		switch r.T.Name {
		case "applications":
			q := deploy.Queue(c.App, d, d.Find(r.T.Name, r.ID()), deploy.Options{})
			if q.Status == "skipped" {
				return app.Fail(409, "A deploy of this app is already queued. Try again when it is done.")
			} else if q.Status != "queued" {
				return app.Fail(409, q.Message)
			}
		case "services":
			if d.Value("SELECT 1 FROM jobs WHERE kind IN ('start_service','restart_service') AND json_extract(args,'$.id') = ?", r.ID()) != nil {
				return app.Fail(409, "A start of this service is running. Try again when it is done.")
			}
			c.Jobs.Enqueue(d, store.Now(), "", "restart_service", body{"id": r.ID(), "latest": true})
		default:
			return database.QueueStart(c.App, d, r, "restart")
		}
		return nil
	}))
	for _, p := range x.Parts {
		scanAudit(c, "image_updated", r, body{"kind": x.Type, "old_ref": p.Image, "new_ref": cmp.Or(p.Digest, p.Ref)})
	}
	return 200, body{}
}

// rebuildImage builds the running commit again without a cache, on the server that runs it.
func rebuildImage(c *api.Ctx) (int, any) {
	r := scanned(c)
	c.Authorize("deploy", r)
	if r.T.Name != "applications" {
		c.Fail(404, "Unknown scope.")
	}
	if r.ID() == 0 {
		c.Fail(403, "Lighter does not rebuild its own resources.")
	}
	q := c.DB.One(deploymentTable, "application_id = ? AND pull_request_id = 0 AND status = 'finished' ORDER BY id DESC", r.ID())
	if q == nil {
		c.Fail(409, "Deploy the app first.")
	}
	if commit := q.Str("commit"); r.Blank("dockerfile") && r.Str("build_pack") != "dockerimage" && (commit == "" || strings.EqualFold(commit, "HEAD")) {
		c.Fail(409, "Lighter does not know which commit runs now. Redeploy the app first.")
	}
	host, home := c.DB.Find("servers", q.Get("server_id")), app.ServerOf(c.DB, r)
	if host == nil || (home == nil || home.ID() != host.ID()) && !c.DB.Exists("additional_destinations", "application_id = ? AND server_id = ?", r.ID(), host.ID()) {
		c.Fail(409, "The server of the running deployment is no longer one of this app.")
	}
	if server.Transferred(host) {
		c.Fail(409, "Another Lighter instance manages this server now.")
	}
	dest := c.DB.One("standalone_dockers", "id = ? AND server_id = ?", q.Get("destination_id"), host.ID())
	result := deploy.Queue(c.App, c.DB, r, deploy.Options{Commit: q.Str("commit"), ForceRebuild: true, GitType: q.Str("git_type"), Server: host, Destination: dest, OnlyThisServer: q.Bool("only_this_server"), DockerRegistryImageTag: q.Str("docker_registry_image_tag")})
	if result.Status != "queued" {
		c.Fail(409, "The rebuild did not start. "+result.Message)
	}
	scanAudit(c, "rebuild", r, body{"commit": q.Str("commit")})
	return 200, body{"deployment_uuid": result.DeploymentUUID}
}

// removeOverride lets the next deployment use the image of the Compose file again.
func removeOverride(c *api.Ctx) (int, any) {
	r, name := scanned(c), c.Param("service")
	if server.Transferred(app.ServerOf(c.DB, r)) {
		c.Fail(409, "This server is managed by another Lighter instance.")
	}
	if r.T.Name != "applications" || r.Map("docker_compose_image_overrides")[name] == nil {
		c.Fail(404, "Image override not found.")
	}
	left := maps.Clone(r.Map("docker_compose_image_overrides"))
	delete(left, name)
	c.DB.Update(r, body{"docker_compose_image_overrides": left})
	scanAudit(c, "image_override_removed", r, body{"service": name})
	return 200, body{}
}

// changeScanner gets the scanner of a server again, or deletes everything that it stored there.
func changeScanner(c *api.Ctx) (int, any) {
	r := scanScope(c)
	if r == nil || r.T.Name != "servers" {
		c.Fail(404, "Unknown scope.")
	}
	if server.Transferred(r) {
		c.Fail(409, "This server is managed by another Lighter instance.")
	}
	if c.R.Method == "DELETE" {
		must(imagescan.DeleteData(c.R.Context(), c.App, r))
		c.Audit("ui.server.image_scanner_data_deleted", body{"team_id": c.Team, "server_uuid": r.UUID(), "server_name": r.Str("name")})
		return 200, body{}
	}
	if !app.SettingsOf(c.DB, r).Bool("is_image_scan_enabled") {
		c.Fail(409, "Turn on image scanning first.")
	}
	imagescan.Prepare(c.App, r)
	return 200, body{}
}

// securityCard shows what each image of a resource needs and why, and why the last scan failed.
func securityCard(x *place, result imagescan.Result) []any {
	path := "/ui/image-scanning/" + x.Kind + "/" + x.Row.UUID()
	header, cards := result.Cards(x.DB)
	out := []any{Facts{{"Security", securityBadge(result.Security)}}}
	if header != "" {
		out = append(out, Text(header))
	}
	for _, card := range cards {
		if len(cards) == 1 {
			out = append(out, imageCard(x, path, card)...)
			continue
		}
		title := card.Ref
		if card.Name != "" {
			title = card.Name + " · " + card.Ref
		}
		out = append(out, Section{Title: title, Note: Badge{card.Label, scanKinds[card.Status]}, Body: imageCard(x, path, card)})
	}
	running, failed := imagescan.ProgressOf(x.App, x.Row)
	if running != nil {
		stage := strings.ReplaceAll(running.Stage, "_", " ")
		out = append(out, Alert{Text: "A scan is running: " + stage + "."})
	} else if failed != nil {
		out = append(out, Alert{Kind: "warn", Text: failed.Message})
	}
	switch {
	case result.Off != nil:
		out = append(out, Text(store.String(result.Security["action"])))
	case len(cards) > 0 || running != nil || failed != nil:
	case x.Kind == "application":
		out = append(out, Text("Not scanned yet. The next deploy scans the image."))
	default:
		out = append(out, Text("Not scanned yet."))
	}
	if x.Kind == "application" && x.can("update") {
		overrides := compose.ImageOverrides(x.Row)
		for _, name := range slices.Sorted(maps.Keys(overrides)) {
			o, _ := overrides[name].(body)
			out = append(out, Section{Title: name, Note: fmt.Sprintf("Runs %s instead of %s of the compose file.", store.String(o["to"]), store.String(o["from"])), Body: []any{
				Button{Label: "Use the image of the compose file", Action: "DELETE " + path + "/override/" + name, Done: "The next deploy uses the image of the compose file."}}})
		}
	}
	if x.can("update") && result.Off == nil {
		b := Button{Label: "Scan now", Action: "POST " + path + "/scan", Done: "Scan started"}
		if running != nil {
			b.Off = "A scan is already running."
		}
		out = append(out, b)
	}
	return out
}

var scanKinds = map[string]string{"update_now": "bad", "update_available": "warn"}

func securityBadge(security body) Badge {
	return Badge{store.String(security["label"]), scanKinds[store.String(security["status"])]}
}

// imageCard explains one image: what to do, which problems that fixes, and how Lighter knows it.
func imageCard(x *place, path string, card imagescan.Card) []any {
	var out []any
	for _, line := range card.Lines {
		out = append(out, Text(line))
	}
	if card.With != "" {
		out = append(out, Text("Updated with "+card.With))
	} else if card.Action != nil {
		out = append(out, actionButton(x, path, card, card.Action))
	}
	if card.Scan != nil {
		if host := x.DB.Find("servers", card.Scan.Get("server_id")); host != nil {
			found := card.Scan.Map("candidates")
			notes := []string{imagescan.CandidateNote(card.Ref, host.Str("name"), found)}
			if base, ok := found["base"].(body); ok {
				notes = append(notes, imagescan.CandidateNote(card.Scan.Str("base_image_ref"), host.Str("name"), base))
			}
			for _, note := range notes {
				if note != "" {
					out = append(out, Text(note))
				}
			}
		}
	}
	if len(card.Problems) > 0 {
		title := "Fixed by this update"
		if card.Status == "no_fix" {
			title = "Not fixed yet"
		}
		table := Table{Head: []string{title, "Severity", "Package", "Advisory"}}
		for _, f := range card.Problems {
			severity := app.Headline(store.String(f["severity"]))
			if f["cvss_score"] != nil {
				severity += fmt.Sprintf(" (CVSS %.1f)", f["cvss_score"])
			}
			if use := store.String(f["use"]); use != "" {
				severity += ", " + use
			}
			var advisory any = store.String(f["display_id"])
			if f["advisory_url"] != nil {
				advisory = Link{Label: store.String(f["display_id"]), URL: store.String(f["advisory_url"])}
			}
			table.Rows = append(table.Rows, Row{Cells: []any{store.String(f["title"]), severity, store.String(f["package"]) + " " + store.String(f["version"]), advisory}})
		}
		out = append(out, table)
	}
	if card.More != "" {
		out = append(out, Text(card.More))
	}
	if card.Source != "" {
		out = append(out, Text("How Lighter knows: "+card.Source))
	}
	if n := len(card.Others); n > 0 {
		table := Table{Head: []string{"Fix", ""}}
		for _, a := range card.Others {
			table.Rows = append(table.Rows, Row{Cells: []any{a.Sentence, actionButton(x, path, card, a)}})
		}
		label := "1 other fix"
		if n > 1 {
			label = fmt.Sprintf("%d other fixes", n)
		}
		out = append(out, Fold{Label: label, Fields: []any{table}})
	}
	return out
}

// actionButton runs an action, or shows the text to copy into a Dockerfile. It is nil when there is nothing to do here.
func actionButton(x *place, path string, card imagescan.Card, a *imagescan.Action) any {
	switch {
	case a.Button && x.can("update") && x.can("deploy") && len(a.Parts) > 0:
		confirm := Confirm{Title: "Update to " + a.Target + "?", Text: a.Warning(x.Row), Button: "Update"}
		label := "Update to " + a.Target
		if a.Type == "pull_latest" {
			confirm.Title, label = "Pull the newest build of "+a.Image+"?", "Pull latest and restart"
			confirm.Points = []string{"Pull the build of " + a.Image + " that Lighter scanned."}
		} else if len(a.Parts) == 1 {
			confirm.Points = []string{strings.TrimSpace(a.Image+" "+card.Digest) + " → " + a.Ref}
		} else {
			for _, p := range a.Parts {
				confirm.Points = append(confirm.Points, p.Name+": "+p.Image+" → "+p.Ref)
			}
		}
		confirm.Points = append(confirm.Points, map[string]string{"application": "Redeploy the app.", "database": "Restart the database.", "service": "Pull the images and restart the service."}[x.Kind])
		return Button{Label: label, Kind: "primary", Action: "POST " + path + "/update", Body: body{"key": a.Key()}, Done: "Update started.", Confirm: &confirm}
	case a.Button && a.Type == "rebuild" && x.can("update") && x.can("deploy"):
		return Button{Label: "Rebuild", Kind: "primary", Action: "POST " + path + "/rebuild", Done: "Rebuild started.", Confirm: &Confirm{Title: "Rebuild without cache?", Text: "Lighter builds the running commit again and deploys it."}}
	case a.Copy != "":
		return Text(a.Copy)
	}
	return nil
}

// scannerCard shows the scanner of a server.
func scannerCard(x *place) []any {
	if !app.SettingsOf(x.DB, x.Row).Bool("is_image_scan_enabled") {
		return nil
	}
	path, now := "/ui/image-scanning/server/"+x.Row.UUID()+"/scanner", imagescan.ScannerOf(x.App, x.Row)
	facts := Facts{{"Scanner", app.Headline(strings.ReplaceAll(cmp.Or(now.State, "not checked"), "_", " "))}}
	if !now.Built.IsZero() {
		facts = append(facts, Fact{"Vulnerability database", moment(now.Built)})
	}
	if now.Disk != nil {
		facts = append(facts, Fact{"Disk space", fmt.Sprintf("%.1f GB", float64(store.ToInt(now.Disk))/1e9)})
	}
	out := []any{facts}
	get := Button{Label: "Get scanner", Action: "POST " + path, Done: "Lighter is getting the scanner."}
	if now.State == "failed" {
		out = append(out, Alert{Kind: "warn", Text: "Lighter could not get the scanner. It failed at: " + strings.ReplaceAll(now.Failed, "_", " ") + "."})
		get.Label = "Try again"
	}
	if now.State == "" || now.State == "failed" {
		out = append(out, get)
	}
	return append(out, Button{Label: "Delete scanner data", Kind: "danger", Action: "DELETE " + path, Done: "Scanner data deleted.", Confirm: &Confirm{Title: "Delete scanner data?", Text: "This turns image scanning off and removes the scanner, its database and the package lists from the server."}})
}
